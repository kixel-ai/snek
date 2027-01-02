use std::{env, fs, path::Path, process::Command};

const GENERATED: &str = "src/generated";

fn main() {
    check_wasm();
    for line in [
        "cargo::rustc-check-cfg=cfg(rattle_packaged)",
        "cargo::rustc-check-cfg=cfg(mir2rs_checked)",
        "cargo::rustc-check-cfg=cfg(mir2rs_scalar)",
        "cargo::rustc-check-cfg=cfg(mir2rs_test_sets)",
        "cargo::rerun-if-env-changed=PATH",
        "cargo::rerun-if-env-changed=XDG_CACHE_HOME",
        "cargo::rerun-if-env-changed=SNEK_ALLOW_MATERIALIZED",
    ] {
        println!("{line}");
    }
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").unwrap();
    let here = Path::new(&manifest_dir);
    let is_library = here.join("library.toml").is_file();
    let name = if is_library {
        println!("cargo::rerun-if-changed=library.toml");
        library_target(here)
    } else {
        for line in [
            "cargo::rerun-if-changed=snek.toml",
            "cargo::rerun-if-changed=mir/rpkg.sha256",
            "cargo::rerun-if-changed=mir/sources.sha256",
        ] {
            println!("{line}");
        }
        package_name(here)
    };
    let executable = format!("snek{}", env::consts::EXE_SUFFIX);
    watch_executable(&executable);
    let is_materialized = here.join(GENERATED).is_dir();
    if is_library {
        watch_library_sources(here, !is_materialized);
    } else {
        watch_sources(here);
    }
    if is_materialized {
        println!("cargo::rerun-if-changed={GENERATED}");
        if !here.join("Cargo.toml.orig").exists()
            && env::var("SNEK_ALLOW_MATERIALIZED").ok().as_deref() != Some("1")
        {
            panic!(
                "src/generated exists in a Git checkout. Delete it, or set SNEK_ALLOW_MATERIALIZED=1 explicitly"
            );
        }
        println!("cargo::rustc-cfg=rattle_packaged");
        let checked = if is_library {
            check_library(here)
        } else {
            check(here)
        };
        if let Err(why) = checked {
            panic!(
                "src/generated is stale: {why}. Run `snek rs materialize {name}` or delete src/generated"
            );
        }
        if !here.join("Cargo.toml.orig").exists() {
            require_snek(here, &name);
        }
        return;
    }
    let out = Path::new(&env::var("OUT_DIR").unwrap()).join("generated");
    let mut command = Command::new(&executable);
    command.args(["rs", "emit", &name, "--out"]).arg(&out);
    if matches!(env::var("OPT_LEVEL").unwrap().as_str(), "s" | "z") {
        command.arg("--size");
    }
    match command.status() {
        Ok(status) if status.success() => {}
        Ok(status) => panic!(
            "`snek rs emit` failed with {status}: if this host lacks the MIR, run `snek fetch {name}`"
        ),
        Err(error) => panic!(
            "can't run `{executable}`, which a Git checkout needs and the crate on crates.io doesn't: {error}. Install it from https://github.com/kixel-ai/snek"
        ),
    }
}

fn watch_executable(executable: &str) {
    if let Some(path) = env::split_paths(&env::var_os("PATH").unwrap_or_default())
        .map(|it| it.join(executable))
        .find(|it| it.is_file())
    {
        println!("cargo::rerun-if-changed={}", path.display());
    }
}

fn watch_sources(here: &Path) {
    for part in ["src", "specs", "lemmas", "proofs"] {
        if here.join(part).is_dir() {
            println!("cargo::rerun-if-changed={}", here.join(part).display());
        }
    }
    let text = fs::read_to_string(here.join("mir/sources.sha256")).unwrap_or_default();
    // The ledger names this crate's own files from the repository's root, whatever the `snek.toml` there says.
    let is_root = |candidate: &Path| {
        let own = here.strip_prefix(candidate).unwrap_or(here);
        let own = format!("{}/", own.to_string_lossy().replace('\\', "/"));
        let mut paths = text.lines().filter_map(|line| line.split_once("  "));
        candidate.join("snek.toml").is_file() && paths.any(|(_, path)| path.starts_with(&own))
    };
    let root = here.ancestors().find(|it| is_root(it)).unwrap_or(here);
    println!(
        "cargo::rerun-if-changed={}",
        root.join("snek.toml").display()
    );
    for line in text.lines() {
        let Some((_, path)) = line.split_once("  ") else {
            continue;
        };
        if path.contains(':') || path.starts_with("SNEK_") || path == "snek.toml" {
            continue;
        }
        let candidate = root.join(path);
        if candidate.is_file() || candidate.is_dir() {
            println!("cargo::rerun-if-changed={}", candidate.display());
        }
    }
}

fn library_repo_root(here: &Path) -> Option<&Path> {
    here.ancestors().find(|it| it.join("snek.toml").is_file())
}

fn library_target(here: &Path) -> String {
    if let Some(root) = library_repo_root(here)
        && let Ok(rel) = here.strip_prefix(root)
    {
        let rel = rel.to_string_lossy().replace('\\', "/");
        return if rel.is_empty() { ".".to_owned() } else { rel };
    }
    let text = fs::read_to_string(here.join("library.toml")).unwrap_or_default();
    for line in text.lines() {
        let trimmed = strip_toml_comment(line).trim();
        if trimmed.starts_with('[') {
            break;
        }
        if let Some(rest) = trimmed.strip_prefix("name") {
            let rest = rest.trim_start();
            if let Some(rest) = rest.strip_prefix('=')
                && let Some(value) = parse_toml_string(rest.trim())
            {
                return value;
            }
        }
    }
    here.file_name().unwrap().to_string_lossy().into_owned()
}

fn watch_library_sources(here: &Path, is_checkout: bool) {
    let root = (!here.join("Cargo.toml.orig").exists())
        .then(|| library_repo_root(here))
        .flatten();
    if let Some(root) = root {
        println!(
            "cargo::rerun-if-changed={}",
            root.join("snek.toml").display()
        );
    }
    let mut member_dirs = Vec::new();
    collect_member_dirs(here, here, &mut member_dirs);
    if is_checkout {
        let library_text = fs::read_to_string(here.join("library.toml"))
            .unwrap_or_else(|error| panic!("can't read library.toml: {error}"));
        let declared = parse_library_crates(&library_text)
            .unwrap_or_else(|error| panic!("invalid library.toml: {error}"));
        let found: std::collections::BTreeSet<String> = member_dirs
            .iter()
            .filter_map(|dir| dir.file_name()?.to_str())
            .map(|name| name.replace('-', "_"))
            .collect();
        let missing: Vec<_> = declared
            .iter()
            .filter(|name| !found.contains(*name))
            .cloned()
            .collect();
        if !missing.is_empty() {
            panic!(
                "library.toml lists member crate(s) not found inside {}: {} (all member crates must live inside the Cargo package directory so Cargo watches and packs them)",
                here.display(),
                missing.join(", ")
            );
        }
    }
    for dir in member_dirs {
        println!(
            "cargo::rerun-if-changed={}",
            dir.join("snek.toml").display()
        );
        for file in [
            "mir/rpkg.sha256",
            "mir/sources.sha256",
            "stand-ins.axioms",
            "imports.axioms",
        ] {
            let path = dir.join(file);
            if path.is_file() {
                println!("cargo::rerun-if-changed={}", path.display());
            }
        }
        for part in ["src", "specs", "lemmas", "proofs"] {
            if dir.join(part).is_dir() {
                println!("cargo::rerun-if-changed={}", dir.join(part).display());
            }
        }
        if let Some(root) = root {
            let text = fs::read_to_string(dir.join("mir/sources.sha256")).unwrap_or_default();
            for line in text.lines() {
                let Some((_, path)) = line.split_once("  ") else {
                    continue;
                };
                if path.contains(':') || path.starts_with("SNEK_") || path == "snek.toml" {
                    continue;
                }
                let candidate = root.join(path);
                if candidate.is_file() || candidate.is_dir() {
                    println!("cargo::rerun-if-changed={}", candidate.display());
                }
            }
        }
    }
}

fn collect_member_dirs(root: &Path, dir: &Path, found: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if !kind.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.starts_with('.') || matches!(name, "target" | "generated") {
            continue;
        }
        if path != root && path.join("snek.toml").is_file() {
            found.push(path.clone());
        }
        collect_member_dirs(root, &path, found);
    }
}

fn package_name(here: &Path) -> String {
    let text = fs::read_to_string(here.join("snek.toml")).expect("snek.toml");
    let mut rs = false;
    for line in text.lines().map(str::trim) {
        if line == "[rs]" {
            rs = true;
        } else if line.starts_with('[') {
            rs = false;
        } else if rs
            && let Some(package) = line
                .strip_prefix("package = \"")
                .and_then(|value| value.strip_suffix('"'))
        {
            return package.to_owned();
        }
    }
    here.file_name().unwrap().to_string_lossy().into_owned()
}

fn require_snek(here: &Path, name: &str) {
    let executable = format!("snek{}", env::consts::EXE_SUFFIX);
    let found = env::split_paths(&env::var_os("PATH").unwrap_or_default())
        .map(|it| it.join(&executable))
        .any(|it| it.is_file());
    if !found {
        panic!(
            "SNEK_ALLOW_MATERIALIZED=1 requires `{executable}` on PATH in a Git checkout. Run `snek rs materialize {name}` only for a package, or remove src/generated"
        );
    }
    let done = Command::new(&executable)
        .args(["rs", "translator-digest"])
        .output()
        .unwrap_or_else(|error| panic!("can't run the `snek` on PATH: {error}"));
    let said = String::from_utf8_lossy(&done.stdout);
    let mut lines = said.lines().map(str::to_owned);
    let digest = lines.next().unwrap_or_default();
    let path = lines.next().unwrap_or_default();
    if !done.status.success() || digest.len() != 64 {
        panic!(
            "the `snek` on PATH doesn't say which translator it has: {}",
            done.status
        );
    }
    println!("cargo::rerun-if-changed={path}");
    let root = fs::read_to_string(here.join("src/generated/lib.rs")).expect("generated lib.rs");
    if digest != header(&root, "snek-translator-sha256").unwrap() {
        panic!(
            "{path} has another translator. Run `snek rs materialize {name}` or delete src/generated"
        );
    }
}

fn check(here: &Path) -> Result<(), String> {
    let read = |path: &str| {
        fs::read_to_string(here.join(path)).map_err(|error| format!("can't read {path}: {error}"))
    };
    let root = read("src/generated/lib.rs")?;
    let hashes = read("mir/rpkg.sha256")?;
    let mir = hashes
        .lines()
        .find_map(|it| it.strip_suffix("  rpkg.json"))
        .ok_or("mir/rpkg.sha256 has no hash of rpkg.json")?;
    if header(&root, "snek-rpkg-sha256")? != mir {
        return Err("mir/rpkg.sha256 has the hash of another MIR".into());
    }
    let sources = read("mir/sources.sha256")?;
    let sources_hash = hashes
        .lines()
        .filter_map(|line| line.strip_suffix("  sources.sha256"))
        .collect::<Vec<_>>();
    if sources_hash.len() != 1 || sources_hash[0] != sha256(sources.as_bytes()) {
        return Err("mir/rpkg.sha256 has another or no sources.sha256".into());
    }
    check_sources(here, &sources)?;
    if read("snek.toml")? != read("src/generated/snek.toml")? {
        return Err("snek.toml has changed since".into());
    }
    check_generated(here)
}

fn header(root: &str, key: &str) -> Result<String, String> {
    root.lines()
        .take_while(|it| it.starts_with("// "))
        .find_map(|it| {
            it.strip_prefix("// ")?
                .strip_prefix(key)?
                .strip_prefix(": ")
        })
        .map(str::to_owned)
        .ok_or_else(|| format!("its lib.rs has no {key}"))
}

fn headers(root: &str, key: &str) -> Vec<String> {
    root.lines()
        .take_while(|it| it.starts_with("// "))
        .filter_map(|it| {
            it.strip_prefix("// ")?
                .strip_prefix(key)?
                .strip_prefix(": ")
        })
        .map(str::to_owned)
        .collect()
}

fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|it| it.is_ascii_digit() || (b'a'..=b'f').contains(&it))
}

fn is_safe_rel_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains(['\\', '\0', '\n', '\r'])
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else if ch == '"' {
            in_double = true;
        } else if ch == '\'' {
            in_single = true;
        } else if ch == '#' {
            return &line[..idx];
        }
    }
    line
}

fn parse_toml_string(raw: &str) -> Option<String> {
    if let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        if inner.contains(['"', '\\']) {
            return None;
        }
        return Some(inner.to_owned());
    }
    if let Some(inner) = raw.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        if inner.contains('\'') {
            return None;
        }
        return Some(inner.to_owned());
    }
    None
}

fn parse_library_crates(text: &str) -> Result<std::collections::BTreeSet<String>, String> {
    let mut crates = std::collections::BTreeSet::new();
    let mut in_crate = false;
    for line in text.lines() {
        let trimmed = strip_toml_comment(line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "[[crates]]" {
            in_crate = true;
            continue;
        }
        if trimmed.starts_with('[') {
            in_crate = false;
            continue;
        }
        if in_crate {
            let Some(rest) = trimmed.strip_prefix("crate") else {
                continue;
            };
            let rest = rest.trim_start();
            let Some(rest) = rest.strip_prefix('=') else {
                continue;
            };
            let raw = parse_toml_string(rest.trim()).ok_or_else(|| {
                format!("library.toml has an unsupported crate entry `{trimmed}`")
            })?;
            let normalized = raw.replace('-', "_");
            if normalized.is_empty() {
                return Err("library.toml has an empty crate name".into());
            }
            if !crates.insert(normalized.clone()) {
                return Err(format!("library.toml lists `{normalized}` more than once"));
            }
        }
    }
    if crates.is_empty() {
        return Err("library.toml lists no member crates".into());
    }
    Ok(crates)
}

fn check_library(here: &Path) -> Result<(), String> {
    let read_bytes = |path: &str| {
        fs::read(here.join(path)).map_err(|error| format!("can't read {path}: {error}"))
    };
    let read = |path: &str| {
        fs::read_to_string(here.join(path)).map_err(|error| format!("can't read {path}: {error}"))
    };

    let root = read("src/generated/lib.rs")?;
    let library_bytes = read_bytes("library.toml")?;
    let library_text =
        String::from_utf8(library_bytes.clone()).map_err(|_| "library.toml isn't UTF-8")?;
    let library_sha = sha256(&library_bytes);
    if header(&root, "snek-library-sha256")? != library_sha {
        return Err("library.toml has changed since it was materialized".into());
    }
    let declared_crates = parse_library_crates(&library_text)?;

    let member_lines = headers(&root, "snek-member");
    if member_lines.is_empty() {
        return Err("its lib.rs has no snek-member headers".into());
    }
    let mut members = Vec::with_capacity(member_lines.len());
    let mut seen_names = std::collections::BTreeSet::new();
    let mut seen_paths = std::collections::BTreeSet::new();
    for line in member_lines {
        let mut parts = line.split(' ');
        let (Some(crate_name), Some(rel_path), Some(mir), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(format!("invalid snek-member header `{line}`"));
        };
        if !is_safe_rel_path(rel_path) {
            return Err(format!("invalid member path `{rel_path}`"));
        }
        let mir = if mir == "none" {
            None
        } else if is_sha256_hex(mir) {
            Some(mir.to_owned())
        } else {
            return Err(format!("invalid MIR hash for member `{crate_name}`"));
        };
        if !seen_names.insert(crate_name.to_owned()) {
            return Err(format!("lib.rs lists member `{crate_name}` more than once"));
        }
        if !seen_paths.insert(rel_path.to_owned()) {
            return Err(format!(
                "lib.rs lists member path `{rel_path}` more than once"
            ));
        }
        members.push((crate_name.to_owned(), rel_path.to_owned(), mir));
    }
    if seen_names != declared_crates {
        return Err("library.toml member crates differ from src/generated/lib.rs".into());
    }
    if !members.iter().any(|(_, _, mir)| mir.is_some()) {
        return Err("src/generated/lib.rs lists no member crate with a committed MIR".into());
    }

    let mut declared_axioms = std::collections::BTreeSet::new();
    for axiom in headers(&root, "snek-axiom") {
        if !is_safe_rel_path(&axiom) {
            return Err(format!("invalid axiom path `{axiom}`"));
        }
        if !seen_paths
            .iter()
            .any(|rel| axiom.starts_with(&format!("{rel}/")))
        {
            return Err(format!("axiom `{axiom}` is outside every listed member"));
        }
        if !declared_axioms.insert(axiom.clone()) {
            return Err(format!("lib.rs lists axiom `{axiom}` more than once"));
        }
    }

    let generated = here.join(GENERATED);
    let manifest_text = read("src/generated/manifest.sha256")?;
    let mut manifest = std::collections::BTreeMap::new();
    for line in manifest_text.lines() {
        let (hash, name) = line
            .split_once("  ")
            .ok_or_else(|| format!("manifest.sha256 has an invalid line `{line}`"))?;
        if !is_sha256_hex(hash) {
            return Err(format!("manifest.sha256 has an invalid hash for {name}"));
        }
        if manifest.insert(name.to_owned(), hash.to_owned()).is_some() {
            return Err(format!("manifest.sha256 names {name} more than once"));
        }
    }

    let mut generated_rs = std::collections::BTreeSet::new();
    for entry in
        fs::read_dir(&generated).map_err(|error| format!("can't read src/generated: {error}"))?
    {
        let entry = entry.map_err(|error| format!("can't read src/generated: {error}"))?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "src/generated has a non-UTF-8 filename".to_owned())?;
        let is_file = entry
            .file_type()
            .map_err(|error| format!("can't inspect src/generated/{name}: {error}"))?
            .is_file();
        if !is_file || !(name.ends_with(".rs") || name == "manifest.sha256") {
            return Err(format!("unexpected entry in src/generated: {name}"));
        }
        if name != "manifest.sha256" {
            generated_rs.insert(name);
        }
    }

    let mut expected_keys = std::collections::BTreeSet::new();
    for name in &generated_rs {
        expected_keys.insert(name.clone());
        let expected_hash = manifest
            .get(name)
            .ok_or_else(|| format!("manifest.sha256 lacks {name}"))?;
        let bytes = fs::read(generated.join(name))
            .map_err(|error| format!("can't read src/generated/{name}: {error}"))?;
        if sha256(&bytes) != *expected_hash {
            return Err(format!(
                "src/generated/{name} changed since it was materialized"
            ));
        }
    }

    expected_keys.insert("library.toml".to_owned());
    let expected_lib = manifest
        .get("library.toml")
        .ok_or("manifest.sha256 lacks library.toml")?;
    if library_sha != *expected_lib {
        return Err("library.toml changed since it was materialized".into());
    }

    let mut proving_sources = Vec::new();
    let mut unproved_members = Vec::new();
    for (crate_name, rel_path, mir_opt) in &members {
        let member_dir = here.join(rel_path);
        let manifest_rel = format!("{rel_path}/snek.toml");
        println!("cargo::rerun-if-changed={manifest_rel}");
        expected_keys.insert(manifest_rel.clone());
        let expected_manifest = manifest
            .get(&manifest_rel)
            .ok_or_else(|| format!("manifest.sha256 lacks {manifest_rel}"))?;
        let member_manifest = read_bytes(&manifest_rel)?;
        if sha256(&member_manifest) != *expected_manifest {
            return Err(format!("{manifest_rel} changed since it was materialized"));
        }

        for axiom_file in ["stand-ins.axioms", "imports.axioms"] {
            let axiom_rel = format!("{rel_path}/{axiom_file}");
            if member_dir.join(axiom_file).exists() && !declared_axioms.contains(&axiom_rel) {
                return Err(format!(
                    "{axiom_rel} exists on disk but is not recorded in src/generated/lib.rs"
                ));
            }
        }

        if let Some(mir_hex) = mir_opt {
            let rpkg_rel = format!("{rel_path}/mir/rpkg.sha256");
            let sources_rel = format!("{rel_path}/mir/sources.sha256");
            println!("cargo::rerun-if-changed={rpkg_rel}");
            println!("cargo::rerun-if-changed={sources_rel}");
            expected_keys.insert(rpkg_rel.clone());
            expected_keys.insert(sources_rel.clone());

            let expected_rpkg = manifest
                .get(&rpkg_rel)
                .ok_or_else(|| format!("manifest.sha256 lacks {rpkg_rel}"))?;
            let rpkg_bytes = read_bytes(&rpkg_rel)?;
            if sha256(&rpkg_bytes) != *expected_rpkg {
                return Err(format!("{rpkg_rel} changed since it was materialized"));
            }
            let hashes =
                String::from_utf8(rpkg_bytes).map_err(|_| format!("{rpkg_rel} isn't UTF-8"))?;
            let mir = hashes
                .lines()
                .find_map(|it| it.strip_suffix("  rpkg.json"))
                .ok_or_else(|| format!("{rpkg_rel} has no hash of rpkg.json"))?;
            if mir != mir_hex {
                return Err(format!("{rpkg_rel} has the hash of another MIR"));
            }

            let expected_sources = manifest
                .get(&sources_rel)
                .ok_or_else(|| format!("manifest.sha256 lacks {sources_rel}"))?;
            let sources_bytes = read_bytes(&sources_rel)?;
            if sha256(&sources_bytes) != *expected_sources {
                return Err(format!("{sources_rel} changed since it was materialized"));
            }
            let sources_hash = hashes
                .lines()
                .filter_map(|line| line.strip_suffix("  sources.sha256"))
                .collect::<Vec<_>>();
            if sources_hash.len() != 1 || sources_hash[0] != sha256(&sources_bytes) {
                return Err(format!("{rpkg_rel} has another or no sources.sha256"));
            }
            let sources = String::from_utf8(sources_bytes)
                .map_err(|_| format!("{sources_rel} isn't UTF-8"))?;
            check_sources_for(&member_dir, &sources, Some((crate_name, rel_path)))?;
            proving_sources.push(sources);
        } else {
            if member_dir.join("mir/rpkg.sha256").exists() {
                return Err(format!(
                    "{rel_path}/mir/rpkg.sha256 exists for member `{crate_name}` that had no MIR when materialized"
                ));
            }
            unproved_members.push((crate_name.as_str(), rel_path.as_str(), member_dir));
        }
    }

    for axiom_rel in &declared_axioms {
        println!("cargo::rerun-if-changed={axiom_rel}");
        expected_keys.insert(axiom_rel.clone());
        let expected_hash = manifest
            .get(axiom_rel)
            .ok_or_else(|| format!("manifest.sha256 lacks {axiom_rel}"))?;
        let bytes = read_bytes(axiom_rel)?;
        if sha256(&bytes) != *expected_hash {
            return Err(format!("{axiom_rel} changed since it was materialized"));
        }
    }

    for (crate_name, rel_path, member_dir) in unproved_members {
        let mut verified = false;
        for sources in &proving_sources {
            if check_sources_match(
                member_dir.as_path(),
                sources,
                Some((crate_name, rel_path)),
                true,
            )? {
                verified = true;
            }
        }
        if !verified {
            let local = collect_local_sources(&member_dir)?;
            if !local.is_empty() {
                return Err(format!(
                    "no member mir/sources.sha256 covers source files of `{crate_name}` ({rel_path})"
                ));
            }
        }
    }

    let manifest_keys: std::collections::BTreeSet<String> = manifest.keys().cloned().collect();
    if manifest_keys != expected_keys {
        return Err(
            "manifest.sha256 doesn't list exactly the generated Rust files, library.toml, and member inputs"
                .into(),
        );
    }
    Ok(())
}

fn check_sources(here: &Path, text: &str) -> Result<(), String> {
    check_sources_for(here, text, None)
}

fn check_sources_for(here: &Path, text: &str, member: Option<(&str, &str)>) -> Result<(), String> {
    let matched = check_sources_match(here, text, member, false)?;
    if !matched {
        let local = collect_local_sources(here)?;
        if !local.is_empty() {
            return Err("mir/sources.sha256 has no source files from this package".into());
        }
    }
    Ok(())
}

fn collect_local_sources(here: &Path) -> Result<std::collections::BTreeSet<String>, String> {
    let mut local = Vec::new();
    for part in ["src", "specs", "lemmas", "proofs"] {
        let root = here.join(part);
        if root.is_dir() {
            collect_sources(&root, &mut local)?;
        }
    }
    let local: std::collections::BTreeSet<_> = local
        .iter()
        .map(|file| {
            file.strip_prefix(here)
                .map(|path| path.to_string_lossy().replace('\\', "/"))
                .map_err(|_| "a source is outside the package")
        })
        .collect::<Result<_, _>>()?;
    Ok(local
        .into_iter()
        .filter(|path| path != "src/lib.rs" && (path.ends_with(".rt") || path.ends_with(".antt")))
        // Only `snek prove --tests` reads these, so the ledger lacks them.
        .filter(|path| {
            let path = path.strip_suffix(".antt").unwrap_or(path);
            path.starts_with("src/") || path.split('/').all(|it| it != "ForTests")
        })
        .collect())
}

fn check_sources_match(
    here: &Path,
    text: &str,
    member: Option<(&str, &str)>,
    allow_extra_src: bool,
) -> Result<bool, String> {
    if text.trim().is_empty() {
        return Err("mir/sources.sha256 is empty".into());
    }
    let mut lines = Vec::new();
    for line in text.lines() {
        let (expected, path) = line
            .split_once("  ")
            .ok_or_else(|| format!("mir/sources.sha256 has an invalid line `{line}`"))?;
        if path == "snek.toml" || path.starts_with("SNEK_") || path.contains(':') {
            continue;
        }
        lines.push((expected.to_owned(), path.to_owned()));
    }
    if lines.is_empty() {
        return Err("mir/sources.sha256 has no source files from this package".into());
    }
    let mut candidates = std::collections::BTreeSet::new();
    for (_, path) in &lines {
        for part in ["/src/", "/specs/", "/lemmas/", "/proofs/"] {
            if let Some((prefix, _)) = path.split_once(part) {
                candidates.insert(prefix.to_owned());
            }
        }
    }
    if let Some((crate_name, rel_path)) = member {
        let suffix = format!("/{rel_path}");
        let by_rel: std::collections::BTreeSet<_> = candidates
            .iter()
            .filter(|prefix| *prefix == rel_path || prefix.ends_with(&suffix))
            .cloned()
            .collect();
        if !by_rel.is_empty() {
            candidates = by_rel;
        } else {
            candidates.retain(|prefix| {
                prefix
                    .rsplit('/')
                    .next()
                    .is_some_and(|last| last.replace('-', "_") == crate_name)
            });
        }
    }
    let local = collect_local_sources(here)?;
    let mut matched = false;
    for prefix in candidates {
        let own: Vec<_> = lines
            .iter()
            .filter_map(|(hash, path)| {
                let inside = path.strip_prefix(&prefix)?.strip_prefix('/')?;
                (inside.starts_with("src/")
                    || inside.starts_with("specs/")
                    || inside.starts_with("lemmas/")
                    || inside.starts_with("proofs/"))
                .then_some((hash, inside.to_owned(), path))
            })
            .collect();
        let listed: std::collections::BTreeSet<_> =
            own.iter().map(|(_, path, _)| path.to_owned()).collect();
        let files_match = if allow_extra_src {
            // A dependency contributes only what its library reaches to a dependent's
            // `mir/sources.sha256`, omitting program-only files like `src/main.rt`.
            // Require every listed file to exist locally and every non-`src/` local
            // `.antt` file to appear in the ledger.
            listed.is_subset(&local)
                && local
                    .iter()
                    .all(|path| path.starts_with("src/") || listed.contains(path))
        } else {
            listed == local
        };
        if own.is_empty() || !files_match {
            continue;
        }
        for (expected, inside, path) in &own {
            let file = here.join(inside);
            let bytes = fs::read(&file)
                .map_err(|error| format!("can't read {}: {error}", file.display()))?;
            if sha256(&bytes) != expected.as_str() {
                return Err(format!("{path} changed since its MIR was proved"));
            }
            println!("cargo::rerun-if-changed={}", file.display());
        }
        matched = true;
        break;
    }
    Ok(matched)
}

fn collect_sources(folder: &Path, found: &mut Vec<std::path::PathBuf>) -> Result<(), String> {
    if folder.file_name().is_some_and(|name| name == "generated") {
        return Ok(());
    }
    for entry in
        fs::read_dir(folder).map_err(|error| format!("can't read {}: {error}", folder.display()))?
    {
        let entry = entry.map_err(|error| format!("can't read {}: {error}", folder.display()))?;
        let path = entry.path();
        if entry
            .file_type()
            .map_err(|error| format!("can't read {}: {error}", path.display()))?
            .is_dir()
        {
            collect_sources(&path, found)?;
        } else {
            found.push(path);
        }
    }
    Ok(())
}

fn check_generated(here: &Path) -> Result<(), String> {
    let generated = here.join(GENERATED);
    let manifest = fs::read_to_string(generated.join("manifest.sha256"))
        .map_err(|error| format!("can't read src/generated/manifest.sha256: {error}"))?;
    let mut expected = std::collections::BTreeMap::new();
    for line in manifest.lines() {
        let (hash, name) = line
            .split_once("  ")
            .ok_or_else(|| format!("manifest.sha256 has an invalid line `{line}`"))?;
        if expected.insert(name.to_owned(), hash.to_owned()).is_some() {
            return Err(format!("manifest.sha256 names {name} more than once"));
        }
    }
    let names: std::collections::BTreeSet<_> = fs::read_dir(&generated)
        .map_err(|error| format!("can't read src/generated: {error}"))?
        .filter_map(|it| it.ok())
        .filter_map(|it| {
            let name = it.file_name().into_string().ok()?;
            (name.ends_with(".rs") || name == "snek.toml").then_some(name)
        })
        .collect();
    if names != expected.keys().cloned().collect() {
        return Err(
            "manifest.sha256 doesn't list exactly the generated Rust and snek.toml files".into(),
        );
    }
    for name in names {
        let bytes = fs::read(generated.join(&name))
            .map_err(|error| format!("can't read {name}: {error}"))?;
        if sha256(&bytes) != expected[&name] {
            return Err(format!(
                "src/generated/{name} changed since it was materialized"
            ));
        }
    }
    Ok(())
}

fn sha256(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut data = input.to_vec();
    let bits = (data.len() as u64) * 8;
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bits.to_be_bytes());
    let (blocks, remainder) = data.as_chunks::<64>();
    assert!(remainder.is_empty());
    for block in blocks {
        let mut w = [0u32; 64];
        for (i, v) in w[..16].iter_mut().enumerate() {
            *v = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let a = w[i - 15];
            let b = w[i - 2];
            w[i] = w[i - 16]
                .wrapping_add(a.rotate_right(7) ^ a.rotate_right(18) ^ (a >> 3))
                .wrapping_add(w[i - 7])
                .wrapping_add(b.rotate_right(17) ^ b.rotate_right(19) ^ (b >> 10));
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut x) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = x
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            x = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(x);
    }
    let mut out = String::new();
    for word in h {
        use std::fmt::Write;
        write!(&mut out, "{word:08x}").unwrap();
    }
    out
}

// Shared with mir2rs and copied verbatim into standalone build scripts. Keep this std-only.
pub fn check_wasm() {
    use std::env;
    println!("cargo::rustc-check-cfg=cfg(mir2rs_wasm_simd128_lshr_ok)");
    if env::var("CARGO_CFG_TARGET_ARCH").as_deref() != Ok("wasm32")
        || !env::var("CARGO_CFG_TARGET_FEATURE")
            .is_ok_and(|s| s.split(',').any(|it| it == "simd128"))
    {
        return;
    }
    let rustc = std::process::Command::new(
        env::var_os("RUSTC")
            .filter(|it| !it.is_empty())
            .unwrap_or_else(|| "rustc".into()),
    );
    let target = env::var("TARGET").unwrap_or_default();
    match wasm_simd128_lshr_ok(rustc, &target) {
        Ok(true) => println!("cargo::rustc-cfg=mir2rs_wasm_simd128_lshr_ok"),
        Ok(false) => {}
        Err(error) => {
            for line in error.to_string().lines() {
                println!("cargo::warning=mir2rs wasm32 +simd128 probe failed: {line}");
            }
        }
    }
}

/// Test rustc's wasm32 SIMD lowering of narrow logical right shifts (#887).
/// A scalar build or an unknown instruction sequence gives no evidence of a fix.
pub fn wasm_simd128_lshr_ok(rustc: std::process::Command, target: &str) -> std::io::Result<bool> {
    let assembly = wasm_assembly(rustc, target, "3")?;
    Ok(wasm_safe(&assembly))
}

// At -O3 these fixed sizes vectorize with no remainder loop; 4-lane `[u8; 4]` and `[u16; 4]`
// plain shift loops stay scalar under rustc -O3, so they are omitted to avoid refusing +simd128
// permanently. Use a wide parameter so the ABI doesn't already clear its high bits. The function
// names also identify the expected stores.
const WASM_SHIFTS: [(&str, u32, usize); 6] = [
    ("probe_u8_16_const", 8, 16),
    ("probe_u8_8_const", 8, 8),
    ("probe_u16_8_const", 16, 8),
    ("probe_u8_16_var", 8, 16),
    ("probe_u8_8_var", 8, 8),
    ("probe_u16_8_var", 16, 8),
];

/// rustc keeps its temporary files beside its output, or in the current folder for `-o -`, under names
/// that depend only on the crate. Probes that share a folder would delete each other's.
fn wasm_folder() -> std::io::Result<std::path::PathBuf> {
    use std::sync::atomic::{AtomicU32, Ordering};
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let base = std::env::var_os("OUT_DIR")
        .filter(|it| !it.is_empty())
        .map_or_else(std::env::temp_dir, Into::into);
    loop {
        let next = NEXT.fetch_add(1, Ordering::Relaxed);
        let folder = base.join(format!("mir2rs-wasm-{}-{next}", std::process::id()));
        match std::fs::create_dir(&folder) {
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            done => return done.map(|()| folder),
        }
    }
}

fn wasm_assembly(
    rustc: std::process::Command,
    target: &str,
    level: &str,
) -> std::io::Result<String> {
    let folder = wasm_folder()?;
    let assembly = wasm_compile(rustc, target, level, &folder.join("probe.s"));
    finish_wasm_assembly(assembly, std::fs::remove_dir_all(&folder))
}

fn finish_wasm_assembly(
    assembly: std::io::Result<String>,
    removed: std::io::Result<()>,
) -> std::io::Result<String> {
    match (assembly, removed) {
        (Ok(assembly), Ok(())) => Ok(assembly),
        (Err(build), Ok(())) => Err(build),
        (Ok(_), Err(cleanup)) => Err(cleanup),
        (Err(build), Err(cleanup)) => Err(std::io::Error::other(format!(
            "{build}; probe cleanup also failed: {cleanup}"
        ))),
    }
}

fn wasm_compile(
    mut rustc: std::process::Command,
    target: &str,
    level: &str,
    path: &std::path::Path,
) -> std::io::Result<String> {
    use std::io::{Error, Write};
    use std::process::Stdio;
    let mut source = String::from("#![no_std]\n");
    for (name, bits, lanes) in WASM_SHIFTS {
        let (param, value) = if name.ends_with("_var") {
            ("x: u32,", format!("(x as u{bits})"))
        } else {
            ("", format!("{}u{bits}", 1 << (bits - 1)))
        };
        let array = format!("[u{bits}; {lanes}]");
        source += &format!(
            "#[unsafe(no_mangle)] pub fn {name}({param} by: &{array}, out: &mut {array}) {{
                for i in 0..{lanes} {{ out[i] = {value} >> (by[i] & {}); }}
            }}\n",
            bits - 1
        );
    }
    let mut child = rustc
        .args([
            "--edition=2024",
            "--crate-type=lib",
            &format!("-Copt-level={level}"),
            "--target",
            target,
            "-Ctarget-feature=+simd128",
            "--emit=asm",
            "-",
            "-o",
        ])
        .arg(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let sent = child
        .stdin
        .take()
        .ok_or_else(|| Error::other("missing rustc stdin"))?
        .write_all(source.as_bytes());
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(Error::other(format!(
            "rustc {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    sent?;
    std::fs::read_to_string(path)
}

fn wasm_safe(assembly: &str) -> bool {
    WASM_SHIFTS
        .into_iter()
        .all(|(name, bits, lanes)| wasm_body(assembly, name, bits, lanes) == Some(true))
}

// Abstract the straight-line wasm stack and locals by the bits that may be set in each i32.
// Fail closed on unknown lowering, malformed bodies, or a shift without a zero-extended LHS.
fn wasm_body(assembly: &str, name: &str, bits: u32, lanes: usize) -> Option<bool> {
    #[derive(Clone, Copy)]
    enum Value {
        Word(u32),
        Vector,
    }
    use Value::{Vector, Word};
    let label = format!("{name}:");
    let mut lines = assembly
        .lines()
        .map(|line| line.split('#').next().unwrap_or_default().trim())
        .filter(|line| !line.is_empty());
    lines.find(|line| *line == label)?;
    let params = if name.ends_with("_var") { 3 } else { 2 };
    let mut locals = vec![Word(u32::MAX); params];
    let mut stack = Vec::new();
    let mask = (1 << bits) - 1;
    let lane = if bits == 8 { "i8x16." } else { "i16x8." };
    let store = if lanes == 8 && bits == 8 {
        "v128.store64_lane"
    } else {
        "v128.store"
    };
    let mut shifts = 0;
    let mut stored = false;
    let mut extracted = false;
    for line in lines {
        let mut words = line.split_whitespace();
        let op = words.next()?;
        let index = words.clone().next().and_then(|it| it.parse::<usize>().ok());
        match op {
            "end_function" => {
                return Some(stored && extracted && shifts == lanes && stack.is_empty());
            }
            _ if stored => return None,
            ".functype" if words.next()? == name => continue,
            ".local" => {
                for ty in words {
                    locals.push(match ty.trim_end_matches(',') {
                        "v128" => Vector,
                        "i32" => Word(u32::MAX),
                        _ => return None,
                    });
                }
            }
            "local.get" => stack.push(*locals.get(index?)?),
            "local.set" | "local.tee" => {
                let value = stack.pop()?;
                *locals.get_mut(index?)? = value;
                if op == "local.tee" {
                    stack.push(value);
                }
            }
            "i32.const" => stack.push(Word(words.next()?.parse::<i32>().ok()? as u32)),
            "i32.and" | "i32.shr_u" => {
                let (Word(rhs), Word(lhs)) = (stack.pop()?, stack.pop()?) else {
                    return None;
                };
                if op == "i32.and" {
                    stack.push(Word(lhs & rhs));
                } else {
                    if lhs > mask {
                        return Some(false);
                    }
                    shifts += 1;
                    stack.push(Word(mask));
                }
            }
            "v128.load" | "v128.load64_zero" => {
                let Word(_) = stack.pop()? else { return None };
                stack.push(Vector);
            }
            op if op == store => {
                let (Vector, Word(_)) = (stack.pop()?, stack.pop()?) else {
                    return None;
                };
                stored = true;
            }
            _ => match op.strip_prefix(lane)? {
                "extract_lane_u" if index? < lanes => {
                    let Vector = stack.pop()? else { return None };
                    extracted = true;
                    stack.push(Word(mask));
                }
                "splat" => {
                    let Word(_) = stack.pop()? else { return None };
                    stack.push(Vector);
                }
                "replace_lane" if index? < lanes => {
                    let (Word(_), Vector) = (stack.pop()?, stack.pop()?) else {
                        return None;
                    };
                    stack.push(Vector);
                }
                _ => return None,
            },
        }
    }
    None
}
