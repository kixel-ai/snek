//! A package on crates.io that is a proven crate: from a Git checkout with `snek`, and as others get it, without. Rattle proved the
//! crates' MIR. This tests what `mir2rs`, Cargo and `rustc` make of it.
#![cfg(unix)]

use std::fs;
#[cfg(feature = "rs")]
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use tempfile::TempDir;

/// The test that the package has too. It asks for the answers of Rattle's interpreter where this says.
#[cfg(feature = "rs")]
const ANSWERS: &str = r#"
#[test]
fn answers() {
    let folder = std::path::PathBuf::from(std::env::var_os("ANSWERS").unwrap());
    let cases = std::fs::read_to_string(folder.join("cases.txt")).unwrap();
    let functions: &[(&str, fn(&[u8]) -> u64)] = &[FUNCTIONS];
    for (name, function) in functions {
        let mut count = 0;
        for line in cases.lines() {
            let mut parts = line.split(' ');
            if parts.next() != Some(*name) {
                continue;
            }
            let (case, answer) = (parts.next().unwrap(), parts.next().unwrap());
            let digit = |it: usize| u8::from_str_radix(&case[2 * it..2 * it + 2], 16).unwrap();
            let bytes: Box<[u8]> = (0..case.len() / 2).map(digit).collect();
            assert_eq!(function(&bytes).to_string(), answer, "{line}");
            count += 1;
        }
        assert!(count > 0, "{name} has no cases");
    }
}
"#;

/// A repository with one package, and the folders that its commands use.
#[cfg(feature = "rs")]
struct Consumer {
    folder: TempDir,
    name: &'static str,
}

#[cfg(feature = "rs")]
fn copy(from: &Path, to: &Path) {
    if from.is_dir() {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let name = entry.unwrap().file_name();
            copy(&from.join(&name), &to.join(&name));
        }
    } else {
        fs::create_dir_all(to.parent().unwrap()).unwrap();
        fs::copy(from, to).unwrap();
    }
}

#[cfg(feature = "rs")]
impl Consumer {
    /// Of the crate of this name, which uses these.
    fn new(name: &'static str, uses: &[&str], functions: &[&str]) -> Self {
        let here = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
        let ours = here.parent().unwrap();
        let it = Consumer {
            // Match the physical paths that child processes see through macOS's /tmp symlink.
            folder: TempDir::new_in(fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap(),
            name,
        };
        let root = it.root();
        // The root's `skipped` names this one, which has to be there.
        fs::create_dir_all(root.join("rattle/corpus")).unwrap();
        fs::copy(ours.join("snek.toml"), root.join("snek.toml")).unwrap();
        fs::write(
            root.join(".gitignore"),
            ".tmp/\ntarget/\n**/src/generated/\n",
        )
        .unwrap();
        for used in uses {
            let folder = root.join("rattle").join(used);
            fs::create_dir(&folder).unwrap();
            let manifest = ours.join("rattle").join(used).join("snek.toml");
            fs::copy(manifest, folder.join("snek.toml")).unwrap();
        }
        let package = it.package();
        for part in ["mir", "proofs", "snek.toml", "specs", "src"] {
            copy(
                &ours.join("rattle").join(name).join(part),
                &package.join(part),
            );
        }
        // Freshness is checked before materialization. Bring every local file
        // named by this crate's source ledger into the temporary checkout,
        // including transitive source dependencies.
        let sources = fs::read_to_string(package.join("mir/sources.sha256")).unwrap();
        for line in sources.lines() {
            let Some((_, path)) = line.split_once("  ") else {
                continue;
            };
            if path.contains(':') || path.starts_with("SNEK_") {
                continue;
            }
            let from = ours.join(path);
            if from.is_file() {
                copy(&from, &root.join(path));
            }
        }
        copy(&here.join("tests/consumer"), &package);
        let manifest = fs::read_to_string(package.join("Cargo.toml")).unwrap();
        let manifest = manifest.replace("\"consumer\"", &format!("\"{name}\""));
        fs::write(package.join("Cargo.toml"), manifest).unwrap();
        let functions = functions
            .iter()
            .map(|it| format!("(\"{it}\", {name}::{it})"));
        let functions = functions.collect::<Vec<_>>().join(", ");
        fs::create_dir(package.join("tests")).unwrap();
        let test = ANSWERS.replace("FUNCTIONS", &functions);
        fs::write(package.join("tests/answers.rs"), test).unwrap();
        // The only `snek` there is, and a copy: another check that builds the workspace replaces the one in `target/`, for which Cargo
        // builds the crate again. `cp` writes it, as this process may fork while it has the file open, and then nobody can run that.
        fs::create_dir(it.folder.path().join("bin")).unwrap();
        let snek = env!("CARGO_BIN_EXE_snek");
        it.run(Command::new("cp").arg(snek).arg(it.snek_path()), true);
        it.run(Command::new("git").args(["init", "-q", "../.."]), true);
        it.run(Command::new("git").args(["add", "../.."]), true);
        it
    }

    fn root(&self) -> PathBuf {
        self.folder.path().join("checkout")
    }

    fn package(&self) -> PathBuf {
        self.root().join("rattle").join(self.name)
    }

    fn snek_path(&self) -> PathBuf {
        self.folder.path().join("bin/snek")
    }

    /// Runs this in the package, and returns all that it says.
    fn run(&self, command: &mut Command, is_fine: bool) -> String {
        let path = std::env::var_os("PATH").unwrap();
        let bin = [self.folder.path().join("bin")].into_iter();
        let path = std::env::join_paths(bin.chain(std::env::split_paths(&path))).unwrap();
        if self.package().join("src/generated").is_dir() {
            command.env("SNEK_ALLOW_MATERIALIZED", "1");
        }
        let done = command
            .env("PATH", path)
            .env("ANSWERS", self.package().join("mir"))
            .env_remove("CARGO_MANIFEST_DIR")
            .env_remove("CARGO_TARGET_DIR")
            .current_dir(self.package())
            .output()
            .unwrap();
        let said = [done.stdout, done.stderr].map(|it| String::from_utf8(it).unwrap());
        let said = said.concat();
        assert_eq!(done.status.success(), is_fine, "{command:?}: {said}");
        said
    }

    fn snek(&self, words: &[&str], is_fine: bool) -> String {
        self.run(Command::new("snek").args(words).arg(self.name), is_fine)
    }

    /// At the `opt-level` that asks for it.
    fn takes_the_rust_for_size(&self) {
        let size = "profile.release.opt-level=\"s\"";
        let mut cargo = Command::new("cargo");
        cargo.args(["check", "--release", "--message-format=json", "--config"]);
        let said = self.run(cargo.arg(size), true);
        // Cargo says where the build script wrote.
        let messages = said.lines().filter(|it| it.starts_with('{'));
        let messages = messages.map(|it| serde_json::from_str::<serde_json::Value>(it).unwrap());
        let built: Vec<_> = messages
            .filter_map(|it| Some(PathBuf::from(it.get("out_dir")?.as_str()?)))
            .collect();
        let [built] = &built[..] else {
            panic!("{said}")
        };
        let out = self.folder.path().join("small");
        self.snek(
            &["rs", "emit", "--size", "--out", out.to_str().unwrap()],
            true,
        );
        let read = |folder: &Path| fs::read(folder.join("mir.rs")).unwrap();
        assert!(read(&built.join("generated")) == read(&out));
    }

    fn both_ways(&self) {
        // A Git checkout.
        let said = self.run(Command::new("cargo").arg("test"), true);
        assert!(said.contains("test answers ... ok"), "{said}");
        assert!(!self.package().join("src/generated").exists());
        let said = self.run(Command::new("cargo").args(["test", "--no-run"]), true);
        assert!(!said.contains("Compiling"), "{said}");
        self.takes_the_rust_for_size();
        let said = self.snek(&["rs", "verify-package"], false);
        assert!(said.contains("run `snek rs materialize` first"), "{said}");

        // What a release does.
        self.snek(&["rs", "materialize"], true);
        let generated = self.package().join("src/generated");
        let read = |folder: &Path, name: &str| {
            fs::read_to_string(folder.join(name)).unwrap_or_else(|error| {
                panic!("can't read {}: {error}", folder.join(name).display())
            })
        };
        let committed = read(&self.package(), "mir/rpkg.sha256");
        let banner = format!(
            "// Generated by snek from proven Rattle MIR {} — do not edit.\n",
            &committed[..64]
        );
        let out = self.folder.path().join("emitted");
        self.snek(&["rs", "emit", "--out", out.to_str().unwrap()], true);
        let mut names = Vec::new();
        let said = self.run(Command::new("snek").args(["rs", "translator-digest"]), true);
        let (translator, path) = said.trim_end().split_once('\n').unwrap();
        assert_eq!(Path::new(path), fs::canonicalize(self.snek_path()).unwrap());
        let of = format!(
            "// snek-rpkg-sha256: {}\n// snek-translator-sha256: {translator}\n",
            &committed[..64]
        );
        for entry in fs::read_dir(&generated).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            let expected = match name.as_str() {
                "snek.toml" => read(&self.package(), "snek.toml"),
                "manifest.sha256" => read(&generated, &name),
                "lib.rs" => format!("{banner}{of}{}", read(&out, &name)),
                _ => format!("{banner}{}", read(&out, &name)),
            };
            assert_eq!(read(&generated, &name), expected);
            names.push(name);
        }
        names.sort();
        assert_eq!(
            names,
            [
                "api.rs",
                "lib.rs",
                "manifest.sha256",
                "mir.rs",
                "rt.rs",
                "simd.rs",
                "snek.toml"
            ]
        );
        let status = self.run(Command::new("git").args(["status", "--porcelain"]), true);
        assert!(!status.contains("generated"), "{status}");

        self.materialized_checks();

        // A build here takes it, until what it is of changes.
        self.run(
            Command::new("cargo")
                .arg("check")
                .env("SNEK_ALLOW_MATERIALIZED", "1"),
            true,
        );
        let manifest = read(&self.package(), "snek.toml");
        fs::write(
            self.package().join("snek.toml"),
            format!("{manifest}# Newer.\n"),
        )
        .unwrap();
        let said = self.run(
            Command::new("cargo")
                .arg("check")
                .env("SNEK_ALLOW_MATERIALIZED", "1"),
            false,
        );
        assert!(said.contains("snek.toml has changed since"), "{said}");
        let said = self.snek(&["rs", "verify-package"], false);
        assert!(said.contains("run `snek rs materialize` first"), "{said}");
        fs::write(self.package().join("snek.toml"), manifest).unwrap();

        // The package runs the same test.
        let said = self.snek(&["rs", "verify-package"], true);
        assert!(said.contains("test answers ... ok"), "{said}");
        let size = said.lines().find(|it| it.starts_with("tested the package"));
        println!("{}", size.expect("it says what it did"));

        // As `cargo publish` does before it uploads. It leaves a copy of the crate, which is none of the repository's.
        let mut cargo = Command::new("cargo");
        self.run(cargo.args(["package", "--allow-dirty"]), true);
        assert!(self.package().join("target/package").exists());
        if self.name == "kodecs_h264" {
            let target = "wasm32-unknown-unknown";
            let ok = mir2rs::wasm_simd128_lshr_ok(Command::new("rustc"), target).unwrap();
            for (flags, builds) in [("-simd128", true), ("+simd128", ok)] {
                let said = self.run(
                    Command::new("cargo")
                        .args([
                            "build",
                            "--offline",
                            "--target",
                            target,
                            "--manifest-path",
                            "target/package/kodecs_h264-0.1.0/Cargo.toml",
                        ])
                        .env_remove("CARGO_ENCODED_RUSTFLAGS")
                        .env("RUSTFLAGS", format!("-Ctarget-feature={flags}")),
                    builds,
                );
                if !builds {
                    assert!(
                        said.contains("https://github.com/kixel-ai/snek/issues/887"),
                        "{said}"
                    );
                }
            }
        }
        self.snek(&["rs", "materialize"], true);
    }

    fn materialized_checks(&self) {
        self.run(
            Command::new("cargo")
                .args([
                    "clippy",
                    "--offline",
                    "--",
                    "-D",
                    "warnings",
                    "-F",
                    "clippy::disallowed_methods",
                ])
                .env("SNEK_ALLOW_MATERIALIZED", "1"),
            true,
        );
        self.run(
            Command::new("cargo")
                .args(["check", "--offline"])
                .env_remove("CARGO_ENCODED_RUSTFLAGS")
                .env("SNEK_ALLOW_MATERIALIZED", "1")
                .env("RUSTFLAGS", "--cfg mir2rs_scalar"),
            true,
        );
        let checked_out = self.run(
            Command::new("cargo")
                .args(["test", "--offline", "--release"])
                .env_remove("CARGO_ENCODED_RUSTFLAGS")
                .env("SNEK_ALLOW_MATERIALIZED", "1")
                .env("RUSTFLAGS", "--cfg mir2rs_checked -D warnings"),
            true,
        );
        assert!(checked_out.contains("test answers ... ok"), "{checked_out}");
        self.run(
            Command::new("cargo")
                .args(["doc", "--offline", "--no-deps"])
                .env_remove("CARGO_ENCODED_RUSTFLAGS")
                .env("SNEK_ALLOW_MATERIALIZED", "1")
                .env("RUSTDOCFLAGS", "-D warnings"),
            true,
        );
    }
}

/// What `build.rs` does with the Rust that a package has. It is run by itself, as it needs no crate for that.
#[test]
fn a_build_takes_only_rust_that_is_not_stale() {
    let folder = TempDir::new().unwrap();
    let here = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let script = folder.path().join("script");
    let built = Command::new("rustc")
        .args(["--edition=2024", "-o"])
        .arg(&script)
        .arg(here.join("tests/consumer/build.rs"))
        .status();
    assert!(built.unwrap().success());

    let package = folder.path().join("package");
    let write = |path: &str, text: &str| {
        let path = package.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    };
    let (mir, translator) = ("a".repeat(64), "b".repeat(64));
    let root = format!(
        "// Generated.\n// snek-rpkg-sha256: {mir}\n// snek-translator-sha256: {translator}\nmod mir;\n"
    );
    let source = "// source\n";
    let sources = format!(
        "{}  package/src/lib.rt\n{}  SNEK_PLAN\n",
        snek::Digest::of(source.as_bytes()),
        "d".repeat(64)
    );
    let hashes = format!(
        "{}  cases.txt\n{mir}  rpkg.json\n{}  sources.sha256\n",
        "c".repeat(64),
        snek::Digest::of(sources.as_bytes())
    );
    let generated_manifest = format!(
        "{}  lib.rs\n{}  snek.toml\n",
        snek::Digest::of(root.as_bytes()),
        snek::Digest::of(b"deps = []\n")
    );
    let whole = || {
        write("src/lib.rt", source);
        write("src/generated/lib.rs", &root);
        write("src/generated/snek.toml", "deps = []\n");
        write("src/generated/manifest.sha256", &generated_manifest);
        write("snek.toml", "deps = []\n");
        write("mir/rpkg.sha256", &hashes);
        write("mir/sources.sha256", &sources);
    };
    // A `snek` that does this, or none.
    let run = |snek: Option<&str>, stale: Option<&str>| {
        let bin = folder.path().join("bin");
        let _ = fs::remove_dir_all(&bin);
        fs::create_dir(&bin).unwrap();
        if let Some(it) = snek {
            use std::os::unix::fs::PermissionsExt;
            let path = bin.join("snek");
            fs::write(&path, format!("#!/bin/sh\n{it}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut command = Command::new(&script);
        command
            .env("PATH", &bin)
            .env_remove("SNEK_ALLOW_MATERIALIZED")
            .env("CARGO_PKG_NAME", "package-name")
            .env("CARGO_MANIFEST_DIR", &package)
            .env("OUT_DIR", folder.path().join("out"))
            .env("OPT_LEVEL", "0")
            .current_dir(&package);
        if snek.is_some() {
            command.env("SNEK_ALLOW_MATERIALIZED", "1");
        }
        let done = command.output().unwrap();
        let said = [done.stdout, done.stderr].map(|it| String::from_utf8(it).unwrap());
        let said = said.concat();
        assert_eq!(done.status.success(), stale.is_none(), "{said}");
        if let Some(why) = stale {
            assert!(said.contains(why), "{said}");
            if !why.starts_with("src/generated exists") {
                let help = "Run `snek rs materialize";
                assert!(said.contains(help), "{said}");
            }
        }
        let mut watched_files = vec!["mir/rpkg.sha256", "mir/sources.sha256", "snek.toml"];
        if package.join("src/generated").is_dir() {
            watched_files.push("src/generated");
        }
        for file in watched_files {
            let watched = format!("cargo::rerun-if-changed={file}\n");
            assert!(said.contains(&watched), "{said}");
        }
        said
    };
    whole();
    run(None, Some("src/generated exists in a Git checkout"));
    write("Cargo.toml.orig", "");
    let said = run(None, None);
    assert!(said.contains("cargo::rerun-if-env-changed=PATH"), "{said}");

    // Cargo runs it again for an edit below the repository's root, which needs no key that says it is one.
    let top = folder.path().join("snek.toml");
    fs::write(&top, "crates = [\"*\"]\n").unwrap();
    let said = run(None, None);
    for watched in [&top, &folder.path().join("package/src/lib.rt")] {
        let watched = format!("cargo::rerun-if-changed={}\n", watched.display());
        assert!(said.contains(&watched), "{watched}{said}");
    }
    fs::remove_file(&top).unwrap();

    // Cargo's hyphenated package name can differ from the Rattle folder. The
    // checkout command still addresses the folder when [rs] has no override.
    whole();
    fs::remove_dir_all(package.join("src/generated")).unwrap();
    run(Some("printf '%s\\n' \"$*\" > called"), None);
    assert!(
        fs::read_to_string(package.join("called"))
            .unwrap()
            .starts_with("rs emit package --out ")
    );

    for (path, text, why) in [
        (
            "mir/rpkg.sha256",
            hashes.replace(&mir, &translator),
            "the hash of another MIR",
        ),
        ("mir/rpkg.sha256", String::new(), "no hash of rpkg.json"),
        ("snek.toml", "deps = [ ]\n".into(), "snek.toml has changed"),
        (
            "src/generated/lib.rs",
            "// Generated.\nmod mir;\n".into(),
            "no snek-rpkg-sha256",
        ),
        (
            "src/generated/lib.rs",
            root.replace("translator", "other"),
            "src/generated/lib.rs changed since it was materialized",
        ),
    ] {
        whole();
        write(path, &text);
        run(None, Some(why));
    }
    whole();
    fs::remove_file(package.join("src/generated/snek.toml")).unwrap();
    run(None, Some("can't read src/generated/snek.toml"));

    whole();
    write("src/lib.rt", "// changed\n");
    run(
        None,
        Some("package/src/lib.rt changed since its MIR was proved"),
    );

    // The ledger lacks what only `snek prove --tests` reads, and no other proof.
    whole();
    write("proofs/ForTests.antt", "");
    write("proofs/ForTests/Helper.antt", "");
    run(None, None);
    write("proofs/ForTestsExtra.antt", "");
    run(None, Some("no source files from this package"));
    fs::remove_dir_all(package.join("proofs")).unwrap();

    // Whoever builds a published crate may have a `snek` for something else.
    whole();
    write("Cargo.toml.orig", "");
    run(None, None);
    write("snek.toml", "deps = [ ]\n");
    run(None, Some("snek.toml has changed"));
}

#[test]
#[cfg(feature = "rs")]
fn every_translation_and_publish_command_refuses_stale_mir() {
    // A child process supplies Cargo's environment to the real build entry point.
    if std::env::var_os("MIR2RS_TEST_BUILD").is_some() {
        assert_eq!(mir2rs::build(), std::process::ExitCode::SUCCESS);
        return;
    }
    let it = Consumer::new(
        "moq_json",
        &["moq_json_doc", "moq_json_patch", "moq_json_window"],
        &[],
    );
    // `snek test` asks Cargo for workspace metadata before reaching its
    // freshness gate. Supply the smallest workspace manifest for this
    // one-package checkout, and commit it so `ffi pack` still sees a clean
    // checkout when it performs its own freshness check.
    fs::write(
        it.root().join("Cargo.toml"),
        "[workspace]\nmembers = [\"rattle/moq_json\"]\nexclude = []\ndependencies = {}\nresolver = \"3\"\n",
    )
    .unwrap();
    // Let Cargo write the exact lockfile shape this synthetic workspace
    // expects. The command under test then uses `--locked`.
    it.run(Command::new("cargo").arg("generate-lockfile"), true);
    let commands: &[&[&str]] = &[
        &["ffi", "pack", "moq_json"],
        &["rs", "emit", "moq_json"],
        &["rs", "materialize", "moq_json"],
        &["rs", "verify-package", "moq_json"],
        &["c", "moq_json"],
        &["js", "moq_json"],
        &["ffi", "moq_json", "--lang", "c"],
        &["test", "--no-cache"],
        &["upload", "moq_json", "--check"],
    ];
    let cargo = it.root().join("generated/moq_json");
    fs::create_dir_all(&cargo).unwrap();
    fs::copy(it.package().join("Cargo.toml"), cargo.join("Cargo.toml")).unwrap();
    let build = |why: Option<&str>, edit: &str| {
        let out = TempDir::new().unwrap();
        let result = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "every_translation_and_publish_command_refuses_stale_mir",
                "--nocapture",
            ])
            .env("CARGO_MANIFEST_DIR", &cargo)
            .env("CARGO_PKG_NAME", "moq_json")
            .env("OPT_LEVEL", "0")
            .env("OUT_DIR", out.path())
            .env("MIR2RS_TEST_BUILD", "1")
            .env("SNEK_ALLOW_STALE_MIR", "1")
            .output()
            .unwrap();
        let said = String::from_utf8([result.stdout, result.stderr].concat()).unwrap();
        assert_eq!(result.status.success(), why.is_none(), "{edit}: {said}");
        if let Some(why) = why {
            assert!(said.contains(why), "{edit}: {said}");
            assert!(!out.path().join("lib.rs").exists());
        } else {
            for input in [
                "moq_json/mir/sources.sha256",
                "moq_json/src/main.rt",
                "moq_json_doc/lemmas/Order.antt",
                "moq_json_doc/snek.toml",
            ] {
                assert!(
                    said.contains(&format!(
                        "cargo::rerun-if-changed={}/rattle/{input}",
                        it.root().display()
                    )),
                    "{said}"
                );
            }
        }
    };
    build(None, "before edits");
    // No crate above reads what only a dependency's program has, so neither `snek` nor Cargo may call it stale.
    let program = it.root().join("rattle/moq_json_doc/src/main.rt");
    fs::write(&program, "fn main() {}\n").unwrap();
    build(None, "a dependency's program");
    it.snek(&["rs", "emit"], true);
    fs::remove_file(program).unwrap();
    // Commit each mutation so that ffi pack sees a clean checkout.
    it.snek(&["rs", "emit"], true);
    for file in [
        "rattle/moq_json/src/main.rt",
        "rattle/moq_json/specs/Lib.antt",
        "rattle/moq_json/proofs/Lib.antt",
        "rattle/moq_json_doc/lemmas/Order.antt",
        "rattle/moq_json_doc/src/value.rt",
        "rattle/moq_json_doc/src/new.rt",
        "rattle/moq_json/src/new.rt",
        "rattle/moq_json/snek.toml",
        "snek.toml",
    ] {
        let path = it.root().join(file);
        let before = fs::read_to_string(&path).ok();
        let text = before.as_deref().unwrap_or_default();
        let changed = match file {
            "snek.toml" => {
                let mut root: toml::Table = toml::from_str(text).unwrap();
                root["rattle"]["commit"] = "1".repeat(40).into();
                toml::to_string(&root).unwrap()
            }
            "rattle/moq_json/snek.toml" => {
                text.replace("  \"moq_json::decoder::impl-Decoder::delta\",", "")
            }
            _ => format!("{text}\n"),
        };
        assert_ne!(text, changed);
        fs::write(&path, changed).unwrap();
        it.run(Command::new("git").args(["add", "-A", "../.."]), true);
        it.run(
            Command::new("git").args([
                "-c",
                "user.name=consumer-test",
                "-c",
                "user.email=consumer-test@example.invalid",
                "-c",
                "commit.gpgSign=false",
                "commit",
                "-qm",
                file,
            ]),
            true,
        );
        for words in commands {
            let said = it.run(
                Command::new("snek")
                    .args(*words)
                    .env("SNEK_ALLOW_STALE_MIR", "1"),
                false,
            );
            assert!(
                said.contains("the MIR that Git has of moq_json is of other sources"),
                "{file} {words:?}: {said}"
            );
        }
        build(Some("changed since"), file);
        if let Some(before) = before {
            fs::write(&path, before).unwrap();
        } else {
            fs::remove_file(path).unwrap();
        }
    }
    let said = it.snek(&["prove", "--write"], false);
    assert!(said.contains("rattle/** -text"), "{said}");

    fs::write(it.package().join("mir/cases.txt"), "changed").unwrap();
    build(Some("cases.txt"), "skewed sibling");
    let error = rattle_ir::proof::package(&it.package()).expect_err("skewed MIR");
    assert!(error.contains("cases.txt"), "{error}");
    let said = it.snek(&["rs", "emit", "--allow-stale-mir"], false);
    assert!(said.contains("cases.txt"), "{said}");
}

#[test]
#[cfg(feature = "rs")]
/// It uses `rbsp`, which is of another repository, and needs none of its files.
fn kodecs_h264_is_the_same_in_a_checkout_and_in_a_package() {
    Consumer::new("kodecs_h264", &[], &["stream_cases"]).both_ways();
}

#[test]
#[cfg(feature = "rs")]
fn moq_auth_is_the_same_in_a_checkout_and_in_a_package() {
    let functions = [
        "claims_cases",
        "text_cases",
        "grant_cases",
        "wire_cases",
        "lease_cases",
    ];
    let uses = ["kixel_net", "record"];
    Consumer::new("moq_auth", &uses, &functions).both_ways();
}

#[test]
#[cfg(feature = "rs")]
fn an_avx2_package_is_warning_free_without_workspace_cfgs() {
    let it = Consumer::new("wire_simd", &["kuic_varint", "record"], &[]);
    it.snek(&["rs", "materialize"], true);
    it.materialized_checks();
    fs::write(
        it.package().join("tests/access.rs"),
        "use wire_simd::allow_avx2;",
    )
    .unwrap();
    let said = it.run(
        Command::new("cargo")
            .args(["check", "--all-features", "--test", "access"])
            .env("SNEK_ALLOW_MATERIALIZED", "1"),
        false,
    );
    assert!(
        said.contains("unresolved import `wire_simd::allow_avx2`"),
        "{said}"
    );
}

/// None of these builds a package.
#[test]
#[cfg(feature = "rs")]
fn a_package_that_is_not_whole_is_refused() {
    let it = Consumer::new("kodecs_h264", &[], &["stream_cases"]);
    let (package, generated) = (it.package(), it.package().join("src/generated"));
    it.snek(&["rs", "materialize"], true);
    it.snek(&["rs", "materialize"], true);

    let mir = fs::read(generated.join("mir.rs")).unwrap();
    let mut edited = mir.clone();
    edited[0] ^= 1;
    fs::write(generated.join("mir.rs"), edited).unwrap();
    let said = it.run(Command::new("cargo").args(["check", "--offline"]), false);
    assert!(
        said.contains("src/generated/mir.rs changed since it was materialized"),
        "{said}"
    );
    let said = it.snek(&["rs", "verify-package"], false);
    assert!(
        said.contains("mir.rs isn't the Rust of the crate's MIR"),
        "{said}"
    );
    fs::write(generated.join("mir.rs"), mir).unwrap();

    let manifest = fs::read_to_string(package.join("Cargo.toml")).unwrap();
    for (from, to, expected) in [
        (
            "  \"/mir/sources.sha256\",\n",
            "",
            "the package lacks mir/sources.sha256",
        ),
        ("  \"/specs/**\",\n", "", "the package lacks specs/"),
        (
            "  \"/src/**\",\n",
            "  \"/src/**/*.rt\", \"/src/lib.rs\",\n",
            "lacks src/generated/api.rs",
        ),
        (
            "/mir/rpkg.sha256",
            "/mir/**",
            "the package has mir/cases.txt",
        ),
    ] {
        assert!(manifest.contains(from));
        fs::write(package.join("Cargo.toml"), manifest.replace(from, to)).unwrap();
        let said = it.snek(&["rs", "verify-package"], false);
        assert!(said.contains(expected), "{said}");
    }

    fs::write(generated.join("ours.rs"), "").unwrap();
    let said = it.snek(&["rs", "materialize"], false);
    assert!(said.contains("ours.rs isn't what snek writes"), "{said}");
    fs::remove_file(package.join("Cargo.toml")).unwrap();
    let said = it.snek(&["rs", "materialize"], false);
    assert!(said.contains("has no Cargo.toml"), "{said}");
}

/// The second run needs no MIR, and an edit that can change the Rust does.
#[test]
#[cfg(feature = "rs")]
fn the_cache_has_what_the_same_inputs_made() {
    let it = Consumer::new("kodecs_h264", &[], &["stream_cases"]);
    let cache = it.folder.path().join("cache");
    let hash = fs::read_to_string(it.package().join("mir/rpkg.sha256")).unwrap();
    let mir = format!("snek/mir/{}.rpkg.zst", &hash[..64]);
    let home = std::env::var_os("XDG_CACHE_HOME").filter(|it| !it.is_empty());
    let home = home.map(PathBuf::from);
    let home = home.unwrap_or_else(|| std::env::home_dir().unwrap().join(".cache"));
    fs::create_dir_all(cache.join("snek/mir")).unwrap();
    fs::copy(home.join(&mir), cache.join(&mir)).unwrap();
    let out = it.folder.path().join("out");
    let emit = |words: &[&str], is_fine: bool| {
        let mut snek = Command::new("snek");
        snek.args(["rs", "emit", it.name, "--out"]).arg(&out);
        it.run(snek.args(words).env("XDG_CACHE_HOME", &cache), is_fine)
    };
    let read = || fs::read(out.join("mir.rs")).unwrap();
    emit(&[], true);
    let first = read();
    fs::write(out.join("stale.rs"), "// Written by mir2rs.\nold").unwrap();
    emit(&[], true);
    assert!(
        !out.join("stale.rs").exists(),
        "emit must remove stale output files"
    );
    emit(&["--size"], true);
    let small = read();
    assert_ne!(first, small);

    fs::remove_file(cache.join(&mir)).unwrap();
    emit(&[], true);
    assert_eq!(read(), first);
    // As when a build replaces the `snek` that runs.
    if cfg!(target_os = "linux") {
        let script = "cp \"$(readlink -f \"$1\")\" gone; exec 3<gone; rm gone; exec /proc/self/fd/3 rs emit \"$2\" --out \"$3\"";
        let mut shell = Command::new("sh");
        shell.args(["-euc", script, "sh"]);
        shell
            .arg(it.folder.path().join("bin/snek"))
            .arg(it.name)
            .arg(&out);
        it.run(shell.env("XDG_CACHE_HOME", &cache), true);
        assert_eq!(read(), first);
    }
    emit(&["--size"], true);
    assert_eq!(read(), small);
    let lacks = "which `snek fetch kodecs_h264` gets";
    let said = emit(&["--export", "kodecs_h264::cases::stream_cases"], false);
    assert!(said.contains(lacks), "{said}");
    let manifest = it.package().join("snek.toml");
    let text = fs::read_to_string(&manifest).unwrap();
    let fewer = text.replace("  \"kodecs_h264::parser::impl-Parser::sps\",\n", "");
    assert_ne!(text, fewer);
    fs::write(&manifest, fewer).unwrap();
    let said = emit(&[], false);
    assert!(said.contains("other sources than these"), "{said}");

    // Whose build says what to do.
    let mut build = Command::new("cargo");
    let build = build.arg("check").env("XDG_CACHE_HOME", &cache);
    let said = it.run(build, false);
    assert!(said.contains("run `snek fetch kodecs_h264`"), "{said}");
}

#[test]
fn standalone_build_script_carries_the_shared_wasm_probe() {
    assert!(
        include_str!("consumer/build.rs").ends_with(include_str!("../../mir2rs-rt/src/wasm.rs"))
    );
}

/// Standalone `build.rs` verification for `library.toml` multi-crate packages, including
/// proved members, unproved members, axioms, checkout `snek rs emit` targeting, and fail-closed
/// negative controls.
#[test]
fn a_library_build_takes_only_rust_that_is_not_stale() {
    let folder = TempDir::new().unwrap();
    let here = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let script = folder.path().join("script");
    let built = Command::new("rustc")
        .args(["--edition=2024", "-o"])
        .arg(&script)
        .arg(here.join("tests/consumer/build.rs"))
        .status();
    assert!(built.unwrap().success());

    let repo = folder.path().join("repo");
    let package = repo.join("crates/combo");
    let write = |path: &str, text: &str| {
        let path = package.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    };
    let mir_alpha = "a".repeat(64);
    let mir_beta = "b".repeat(64);
    let translator = "c".repeat(64);
    let library_toml = "\
name = \"combo\"
[[crates]]
crate = \"alpha\"
[[crates]]
crate = \"beta\"
[[crates]]
crate = \"shared\"
";
    let alpha_toml =
        "[rs]\nexports = [\"alpha::f\"]\n[rs.stand-ins]\nclock = \"stand_ins::clock\"\n";
    let beta_toml = "[rs]\nexports = [\"beta::g\"]\n";
    let shared_toml = "deps = []\n";
    let alpha_src = "// alpha\n";
    let beta_src = "// beta\n";
    let shared_src = "// shared\n";
    let alpha_axioms = "axiom clock::now\n";

    let alpha_sources = format!(
        "{}  rattle/alpha/src/lib.rt\n{}  rattle/shared/src/lib.rt\n{}  SNEK_PLAN\n",
        snek::Digest::of(alpha_src.as_bytes()),
        snek::Digest::of(shared_src.as_bytes()),
        "d".repeat(64)
    );
    let alpha_rpkg = format!(
        "{mir_alpha}  rpkg.json\n{}  sources.sha256\n",
        snek::Digest::of(alpha_sources.as_bytes())
    );
    let beta_sources = format!(
        "{}  rattle/beta/src/lib.rt\n{}  SNEK_PLAN\n",
        snek::Digest::of(beta_src.as_bytes()),
        "e".repeat(64)
    );
    let beta_rpkg = format!(
        "{mir_beta}  rpkg.json\n{}  sources.sha256\n",
        snek::Digest::of(beta_sources.as_bytes())
    );
    let lib_rs = format!(
        "// Generated by snek from proven Rattle MIR for library combo — do not edit.\n\
         // The Rust is conditional (stand-ins.axioms): alpha: stand-ins (clock) via stand-ins.axioms — only tests check.\n\
         // snek-library-sha256: {}\n\
         // snek-member: alpha rattle/alpha {mir_alpha}\n\
         // snek-member: beta rattle/beta {mir_beta}\n\
         // snek-member: shared rattle/shared none\n\
         // snek-axiom: rattle/alpha/stand-ins.axioms\n\
         // snek-translator-sha256: {translator}\n\
         mod mir;\n",
        snek::Digest::of(library_toml.as_bytes())
    );
    let mir_rs = "// Generated by snek from proven Rattle MIR for library combo — do not edit.\n";
    let manifest_entries: [(&str, &[u8]); 10] = [
        ("lib.rs", lib_rs.as_bytes()),
        ("mir.rs", mir_rs.as_bytes()),
        ("library.toml", library_toml.as_bytes()),
        ("rattle/alpha/mir/rpkg.sha256", alpha_rpkg.as_bytes()),
        ("rattle/alpha/mir/sources.sha256", alpha_sources.as_bytes()),
        ("rattle/alpha/snek.toml", alpha_toml.as_bytes()),
        ("rattle/alpha/stand-ins.axioms", alpha_axioms.as_bytes()),
        ("rattle/beta/mir/rpkg.sha256", beta_rpkg.as_bytes()),
        ("rattle/beta/mir/sources.sha256", beta_sources.as_bytes()),
        ("rattle/beta/snek.toml", beta_toml.as_bytes()),
    ];
    let mut generated_manifest = String::new();
    for (name, bytes) in manifest_entries {
        generated_manifest.push_str(&format!("{}  {name}\n", snek::Digest::of(bytes)));
    }
    generated_manifest.push_str(&format!(
        "{}  rattle/shared/snek.toml\n",
        snek::Digest::of(shared_toml.as_bytes())
    ));

    let whole = || {
        let _ = fs::remove_dir_all(&package);
        fs::create_dir_all(&repo).unwrap();
        fs::write(
            repo.join("snek.toml"),
            "crates = [\"crates/combo/rattle/*\"]\n",
        )
        .unwrap();
        write("library.toml", library_toml);
        write("rattle/alpha/snek.toml", alpha_toml);
        write("rattle/alpha/src/lib.rt", alpha_src);
        write("rattle/alpha/mir/rpkg.sha256", &alpha_rpkg);
        write("rattle/alpha/mir/sources.sha256", &alpha_sources);
        write("rattle/alpha/stand-ins.axioms", alpha_axioms);
        write("rattle/beta/snek.toml", beta_toml);
        write("rattle/beta/src/lib.rt", beta_src);
        write("rattle/beta/mir/rpkg.sha256", &beta_rpkg);
        write("rattle/beta/mir/sources.sha256", &beta_sources);
        write("rattle/shared/snek.toml", shared_toml);
        write("rattle/shared/src/lib.rt", shared_src);
        write("src/generated/lib.rs", &lib_rs);
        write("src/generated/mir.rs", mir_rs);
        write("src/generated/manifest.sha256", &generated_manifest);
        write("Cargo.toml.orig", "");
    };

    let run = |snek: Option<&str>, stale: Option<&str>| {
        let bin = folder.path().join("bin");
        let _ = fs::remove_dir_all(&bin);
        fs::create_dir(&bin).unwrap();
        if let Some(it) = snek {
            use std::os::unix::fs::PermissionsExt;
            let path = bin.join("snek");
            fs::write(&path, format!("#!/bin/sh\n{it}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut command = Command::new(&script);
        command
            .env("PATH", &bin)
            .env_remove("SNEK_ALLOW_MATERIALIZED")
            .env("CARGO_PKG_NAME", "combo")
            .env("CARGO_MANIFEST_DIR", &package)
            .env("OUT_DIR", folder.path().join("out"))
            .env("OPT_LEVEL", "0")
            .current_dir(&package);
        if snek.is_some() {
            command.env("SNEK_ALLOW_MATERIALIZED", "1");
        }
        let done = command.output().unwrap();
        let said = [done.stdout, done.stderr].map(|it| String::from_utf8(it).unwrap());
        let said = said.concat();
        assert_eq!(done.status.success(), stale.is_none(), "{said}");
        if let Some(why) = stale {
            assert!(said.contains(why), "{said}");
        }
        said
    };

    // Published offline tarball succeeds without snek.
    whole();
    let said = run(None, None);
    assert!(
        said.contains("cargo::rerun-if-changed=library.toml\n"),
        "{said}"
    );
    assert!(
        said.contains("cargo::rerun-if-changed=rattle/alpha/mir/rpkg.sha256\n"),
        "{said}"
    );
    assert!(
        said.contains("cargo::rerun-if-changed=rattle/alpha/stand-ins.axioms\n"),
        "{said}"
    );

    // Git checkout without Cargo.toml.orig requires SNEK_ALLOW_MATERIALIZED=1 and matching translator.
    whole();
    fs::remove_file(package.join("Cargo.toml.orig")).unwrap();
    run(None, Some("src/generated exists in a Git checkout"));
    run(
        Some(&format!("printf '%s\\n/bin/snek\\n' '{translator}'")),
        None,
    );
    run(
        Some(&format!("printf '%s\\n/bin/snek\\n' '{}'", "f".repeat(64))),
        Some("has another translator"),
    );

    // Checkout mode without src/generated invokes `snek rs emit crates/combo --out ...`.
    whole();
    fs::remove_dir_all(package.join("src/generated")).unwrap();
    fs::remove_file(package.join("Cargo.toml.orig")).unwrap();
    run(Some("printf '%s\\n' \"$*\" > called"), None);
    assert!(
        fs::read_to_string(package.join("called"))
            .unwrap()
            .starts_with("rs emit crates/combo --out ")
    );

    // Checkout mode fails closed if `library.toml` lists a member crate not present inside the
    // Cargo package directory (otherwise Cargo would not watch that member's sources).
    whole();
    fs::remove_dir_all(package.join("src/generated")).unwrap();
    fs::remove_file(package.join("Cargo.toml.orig")).unwrap();
    fs::remove_dir_all(package.join("rattle/beta")).unwrap();
    run(
        Some("printf '%s\\n' \"$*\" > called"),
        Some("library.toml lists member crate(s) not found inside"),
    );

    // An unproved member may have program-only `src/main.rt` omitted from the dependent's
    // `mir/sources.sha256`, while editing its library source or adding an unverified spec still
    // fails closed.
    whole();
    write("rattle/shared/src/main.rt", "fn main() {}\n");
    run(None, None);
    write("rattle/shared/specs/Extra.antt", "// unverified\n");
    run(
        None,
        Some("no member mir/sources.sha256 covers source files of `shared`"),
    );

    // Negative controls on published materialized package.
    for (path, text, why) in [
        (
            "library.toml",
            format!("{library_toml}# edited\n"),
            "library.toml has changed",
        ),
        (
            "rattle/beta/mir/rpkg.sha256",
            beta_rpkg.replace(&mir_beta, &translator),
            "rattle/beta/mir/rpkg.sha256 changed since it was materialized",
        ),
        (
            "rattle/alpha/snek.toml",
            format!("{alpha_toml}# edited\n"),
            "rattle/alpha/snek.toml changed since it was materialized",
        ),
        (
            "rattle/alpha/stand-ins.axioms",
            "axiom clock::other\n".into(),
            "rattle/alpha/stand-ins.axioms changed since it was materialized",
        ),
        (
            "rattle/alpha/src/lib.rt",
            "// tampered alpha\n".into(),
            "rattle/alpha/src/lib.rt changed since its MIR was proved",
        ),
        (
            "rattle/shared/src/lib.rt",
            "// tampered shared\n".into(),
            "rattle/shared/src/lib.rt changed since its MIR was proved",
        ),
        (
            "src/generated/mir.rs",
            "// tampered\n".into(),
            "src/generated/mir.rs changed since it was materialized",
        ),
        (
            "src/generated/manifest.sha256",
            generated_manifest
                .lines()
                .filter(|line| !line.ends_with("rattle/shared/snek.toml"))
                .map(|line| format!("{line}\n"))
                .collect(),
            "manifest.sha256 lacks rattle/shared/snek.toml",
        ),
        (
            "src/generated/manifest.sha256",
            format!("{generated_manifest}{}  extra.txt\n", "0".repeat(64)),
            "manifest.sha256 doesn't list exactly",
        ),
    ] {
        whole();
        write(path, &text);
        run(None, Some(why));
    }

    // Unexpected axiom file added after materialization fails closed.
    whole();
    write("rattle/beta/imports.axioms", "axiom beta::ext\n");
    run(None, Some("rattle/beta/imports.axioms exists on disk"));

    // Unexpected proof added to an unproved member fails closed.
    whole();
    write("rattle/shared/mir/rpkg.sha256", &beta_rpkg);
    run(
        None,
        Some("rattle/shared/mir/rpkg.sha256 exists for member"),
    );

    // Path traversal in snek-member header fails closed.
    whole();
    let bad_lib = lib_rs.replace("rattle/beta", "../escape");
    write("src/generated/lib.rs", &bad_lib);
    run(None, Some("invalid member path"));
}

/// End-to-end multi-crate `library.toml` package exercising `[external]` dependencies (`rbsp`,
/// `kio`, `paths`), checkout mode, cold vs warm cache materialization, offline `verify-package`
/// without `snek` on `PATH`, and fail-closed negative controls.
#[test]
#[cfg(feature = "rs")]
fn a_library_package_is_the_same_in_a_checkout_and_in_a_package() {
    let here = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let ours = here.parent().unwrap();
    let folder = TempDir::new_in(fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
    let root = folder.path().join("checkout");
    fs::create_dir_all(root.join("rattle/corpus")).unwrap();
    fs::copy(ours.join("snek.toml"), root.join("snek.toml")).unwrap();
    fs::write(
        root.join(".gitignore"),
        ".tmp/\ntarget/\n**/src/generated/\n",
    )
    .unwrap();

    // Unlisted local dependencies of moq_auth stay outside Cargo's `include` list,
    // matching how single-crate packages ship only their own Rattle sources.
    for used in ["kixel_net", "record"] {
        let dir = root.join("rattle").join(used);
        fs::create_dir_all(&dir).unwrap();
        fs::copy(
            ours.join("rattle").join(used).join("snek.toml"),
            dir.join("snek.toml"),
        )
        .unwrap();
    }

    for member in ["kodecs_h264", "moq_auth"] {
        let dest = root.join("rattle").join(member);
        for part in ["mir", "proofs", "snek.toml", "specs", "src"] {
            copy(
                &ours.join("rattle").join(member).join(part),
                &dest.join(part),
            );
        }
        let sources = fs::read_to_string(dest.join("mir/sources.sha256")).unwrap();
        for line in sources.lines() {
            let Some((_, path)) = line.split_once("  ") else {
                continue;
            };
            if path.contains(':') || path.starts_with("SNEK_") {
                continue;
            }
            let from = ours.join(path);
            if from.is_file() {
                copy(&from, &root.join(path));
            }
        }
    }

    let library_toml = "\
name = \"combined\"

[[crates]]
crate = \"kodecs_h264\"
module = \"h264\"
exports = [
  \"kodecs_h264::nal::*\",
  \"kodecs_h264::cases::stream_cases\",
]

[[crates]]
crate = \"moq_auth\"
module = \"auth\"
exports = [
  \"moq_auth::decide::*\",
  \"moq_auth::answer::claims_cases\",
  \"moq_auth::answer::wire_cases\",
]
";
    fs::write(root.join("library.toml"), library_toml).unwrap();
    copy(
        &here.join("tests/consumer/build.rs"),
        &root.join("build.rs"),
    );
    copy(
        &here.join("tests/consumer/src/lib.rs"),
        &root.join("src/lib.rs"),
    );

    let cargo_toml = r#"[package]
name = "combined"
version = "0.1.0"
edition = "2024"
rust-version = "1.91"

description = "A multi-crate library of Rattle, as Rust"
license = "MIT"
include = [
  "/build.rs",
  "/library.toml",
  "/src/**",
  "/tests/**",
  "/rattle/kodecs_h264/snek.toml",
  "/rattle/kodecs_h264/mir/rpkg.sha256",
  "/rattle/kodecs_h264/mir/sources.sha256",
  "/rattle/kodecs_h264/src/**",
  "/rattle/kodecs_h264/specs/**",
  "/rattle/kodecs_h264/proofs/**",
  "/rattle/moq_auth/snek.toml",
  "/rattle/moq_auth/mir/rpkg.sha256",
  "/rattle/moq_auth/mir/sources.sha256",
  "/rattle/moq_auth/src/**",
  "/rattle/moq_auth/specs/**",
  "/rattle/moq_auth/proofs/**",
]
"#;
    fs::write(root.join("Cargo.toml"), cargo_toml).unwrap();

    fs::create_dir(root.join("tests")).unwrap();
    fs::write(
        root.join("tests/answers.rs"),
        r#"
fn check_cases(file: &str, functions: &[(&str, fn(&[u8]) -> u64)]) {
    let folder = std::path::PathBuf::from(std::env::var_os("ANSWERS").unwrap());
    let cases = std::fs::read_to_string(folder.join(file)).unwrap();
    for (name, function) in functions {
        let mut count = 0;
        for line in cases.lines() {
            let mut parts = line.split(' ');
            if parts.next() != Some(*name) {
                continue;
            }
            let (case, answer) = (parts.next().unwrap(), parts.next().unwrap());
            let digit = |it: usize| u8::from_str_radix(&case[2 * it..2 * it + 2], 16).unwrap();
            let bytes: Box<[u8]> = (0..case.len() / 2).map(digit).collect();
            assert_eq!(function(&bytes).to_string(), answer, "{line}");
            count += 1;
        }
        assert!(count > 0, "{name} has no cases");
    }
}

#[test]
fn answers() {
    check_cases(
        "kodecs_h264/mir/cases.txt",
        &[("stream_cases", combined::h264::stream_cases)],
    );
    check_cases(
        "moq_auth/mir/cases.txt",
        &[
            ("claims_cases", combined::auth::claims_cases),
            ("wire_cases", combined::auth::wire_cases),
        ],
    );
}
"#,
    )
    .unwrap();

    fs::create_dir(folder.path().join("bin")).unwrap();
    let snek_path = folder.path().join("bin/snek");
    let run = |command: &mut Command, is_fine: bool| -> String {
        let path = std::env::var_os("PATH").unwrap();
        let bin = [folder.path().join("bin")].into_iter();
        let path = std::env::join_paths(bin.chain(std::env::split_paths(&path))).unwrap();
        if root.join("src/generated").is_dir() {
            command.env("SNEK_ALLOW_MATERIALIZED", "1");
        }
        let done = command
            .env("PATH", path)
            .env("ANSWERS", root.join("rattle"))
            .env_remove("CARGO_MANIFEST_DIR")
            .env_remove("CARGO_TARGET_DIR")
            .current_dir(&root)
            .output()
            .unwrap();
        let said = [done.stdout, done.stderr].map(|it| String::from_utf8(it).unwrap());
        let said = said.concat();
        assert_eq!(done.status.success(), is_fine, "{command:?}: {said}");
        said
    };
    run(
        Command::new("cp")
            .arg(env!("CARGO_BIN_EXE_snek"))
            .arg(&snek_path),
        true,
    );
    run(Command::new("git").args(["init", "-q"]), true);
    run(Command::new("git").args(["add", "."]), true);

    // 1. Git checkout mode runs `snek rs emit .` and passes both members' interpreter answers.
    let said = run(Command::new("cargo").arg("test"), true);
    assert!(said.contains("test answers ... ok"), "{said}");
    assert!(!root.join("src/generated").exists());
    let said = run(
        Command::new("snek").args(["rs", "verify-package", "."]),
        false,
    );
    assert!(said.contains("run `snek rs materialize` first"), "{said}");

    // 2. Cold vs warm cache materialization produces byte-for-byte identical outputs.
    let cache = folder.path().join("cache");
    let home = std::env::var_os("XDG_CACHE_HOME")
        .filter(|it| !it.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::home_dir().unwrap().join(".cache"));
    fs::create_dir_all(cache.join("snek/mir")).unwrap();
    let mut copied_mirs = Vec::new();
    for member in ["kodecs_h264", "moq_auth"] {
        let hash =
            fs::read_to_string(root.join("rattle").join(member).join("mir/rpkg.sha256")).unwrap();
        let mir = format!("snek/mir/{}.rpkg.zst", &hash[..64]);
        fs::copy(home.join(&mir), cache.join(&mir)).unwrap();
        copied_mirs.push(cache.join(&mir));
    }

    let snapshot = |dir: &Path| -> std::collections::BTreeMap<String, Vec<u8>> {
        let mut files = std::collections::BTreeMap::new();
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            files.insert(name, fs::read(entry.path()).unwrap());
        }
        files
    };

    run(
        Command::new("snek")
            .args(["rs", "materialize", "."])
            .env("XDG_CACHE_HOME", &cache),
        true,
    );
    let cold_files = snapshot(&root.join("src/generated"));
    let names: Vec<_> = cold_files.keys().map(String::as_str).collect();
    assert_eq!(
        names,
        [
            "api.rs",
            "lib.rs",
            "manifest.sha256",
            "mir.rs",
            "rt.rs",
            "simd.rs"
        ]
    );
    let lib_rs = String::from_utf8(cold_files["lib.rs"].clone()).unwrap();
    assert!(!lib_rs.contains("conditional"), "{lib_rs}");
    assert!(
        lib_rs.contains("// snek-member: kodecs_h264 rattle/kodecs_h264 "),
        "{lib_rs}"
    );
    assert!(
        lib_rs.contains("// snek-member: moq_auth rattle/moq_auth "),
        "{lib_rs}"
    );

    // Delete the MIR files so the second materialization MUST come from the warm `rs/` cache.
    for mir in &copied_mirs {
        fs::remove_file(mir).unwrap();
    }
    fs::remove_dir_all(root.join("src/generated")).unwrap();
    run(
        Command::new("snek")
            .args(["rs", "materialize", "."])
            .env("XDG_CACHE_HOME", &cache),
        true,
    );
    let warm_files = snapshot(&root.join("src/generated"));
    assert_eq!(
        cold_files, warm_files,
        "cold and warm cache materialization must be byte-for-byte identical"
    );

    // 3. Offline `verify-package` (with `snek` removed from PATH) and Clippy/scalar/doc checks.
    let said = run(
        Command::new("snek")
            .args(["rs", "verify-package", "."])
            .env("XDG_CACHE_HOME", &cache),
        true,
    );
    assert!(said.contains("test answers ... ok"), "{said}");
    assert!(said.contains("tested the package of ."), "{said}");
    run(
        Command::new("cargo")
            .args([
                "clippy",
                "--offline",
                "--",
                "-D",
                "warnings",
                "-F",
                "clippy::disallowed_methods",
            ])
            .env("SNEK_ALLOW_MATERIALIZED", "1"),
        true,
    );
    run(
        Command::new("cargo")
            .args(["check", "--offline"])
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env("SNEK_ALLOW_MATERIALIZED", "1")
            .env("RUSTFLAGS", "--cfg mir2rs_scalar"),
        true,
    );
    run(
        Command::new("cargo")
            .args(["doc", "--offline", "--no-deps"])
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env("SNEK_ALLOW_MATERIALIZED", "1")
            .env("RUSTDOCFLAGS", "-D warnings"),
        true,
    );

    // 4. Negative controls:
    // (a) Tampered generated file fails both `cargo check` and `verify-package`.
    let mir_path = root.join("src/generated/mir.rs");
    let mir_bytes = fs::read(&mir_path).unwrap();
    let mut tampered = mir_bytes.clone();
    tampered[0] ^= 1;
    fs::write(&mir_path, tampered).unwrap();
    let said = run(Command::new("cargo").args(["check", "--offline"]), false);
    assert!(
        said.contains("src/generated/mir.rs changed since it was materialized"),
        "{said}"
    );
    let said = run(
        Command::new("snek")
            .args(["rs", "verify-package", "."])
            .env("XDG_CACHE_HOME", &cache),
        false,
    );
    assert!(
        said.contains("mir.rs isn't the Rust of the library's MIR"),
        "{said}"
    );
    fs::write(&mir_path, mir_bytes).unwrap();

    // (b) Modified `library.toml` after materialization fails both `cargo check` and `verify-package`.
    fs::write(
        root.join("library.toml"),
        format!("{library_toml}# edited\n"),
    )
    .unwrap();
    let said = run(Command::new("cargo").args(["check", "--offline"]), false);
    assert!(said.contains("library.toml has changed"), "{said}");
    let said = run(
        Command::new("snek").args(["rs", "verify-package", "."]),
        false,
    );
    assert!(said.contains("run `snek rs materialize` first"), "{said}");
    fs::write(root.join("library.toml"), library_toml).unwrap();

    // (c) Stale single member `mir/rpkg.sha256` fails both `cargo check` and `verify-package`.
    let rpkg_path = root.join("rattle/moq_auth/mir/rpkg.sha256");
    let rpkg_orig = fs::read_to_string(&rpkg_path).unwrap();
    let rpkg_bad = format!("{}{}", "0".repeat(64), &rpkg_orig[64..]);
    fs::write(&rpkg_path, &rpkg_bad).unwrap();
    let said = run(Command::new("cargo").args(["check", "--offline"]), false);
    assert!(
        said.contains("rattle/moq_auth/mir/rpkg.sha256 changed since it was materialized"),
        "{said}"
    );
    let said = run(
        Command::new("snek")
            .args(["rs", "verify-package", "."])
            .env("XDG_CACHE_HOME", &cache),
        false,
    );
    assert!(
        said.contains("lacks the MIR") || said.contains("run `snek rs materialize` first"),
        "{said}"
    );
    fs::write(&rpkg_path, rpkg_orig).unwrap();

    // (d) Modified single member `.rt` source fails `materialize`, `verify-package`, and `cargo check`.
    let rt_path = root.join("rattle/kodecs_h264/src/lib.rt");
    let rt_orig = fs::read_to_string(&rt_path).unwrap();
    fs::write(&rt_path, format!("{rt_orig}\n")).unwrap();
    let said = run(
        Command::new("snek")
            .args(["rs", "materialize", "."])
            .env("XDG_CACHE_HOME", &cache),
        false,
    );
    assert!(
        said.contains("the MIR that Git has of kodecs_h264 is of other sources"),
        "{said}"
    );
    let said = run(Command::new("cargo").args(["check", "--offline"]), false);
    assert!(
        said.contains("rattle/kodecs_h264/src/lib.rt changed since its MIR was proved"),
        "{said}"
    );
    fs::write(&rt_path, rt_orig).unwrap();

    // (e) Omitted member source, omitted generated files, and stray `mir/cases.txt` in Cargo.toml `include`.
    for (from, to, expected) in [
        (
            "  \"/rattle/kodecs_h264/specs/**\",\n",
            "",
            "the package lacks rattle/kodecs_h264/specs/",
        ),
        (
            "  \"/rattle/moq_auth/mir/sources.sha256\",\n",
            "",
            "the package lacks rattle/moq_auth/mir/sources.sha256",
        ),
        (
            "  \"/src/**\",\n",
            "  \"/src/lib.rs\",\n",
            "the package lacks src/generated/api.rs",
        ),
        (
            "/rattle/moq_auth/mir/rpkg.sha256",
            "/rattle/moq_auth/mir/**",
            "the package has rattle/moq_auth/mir/calls.txt",
        ),
    ] {
        assert!(cargo_toml.contains(from));
        fs::write(root.join("Cargo.toml"), cargo_toml.replace(from, to)).unwrap();
        let said = run(
            Command::new("snek")
                .args(["rs", "verify-package", "."])
                .env("XDG_CACHE_HOME", &cache),
            false,
        );
        assert!(said.contains(expected), "{said}");
    }
    fs::write(root.join("Cargo.toml"), cargo_toml).unwrap();

    // (f) A library.toml whose Cargo package does not enclose its member crates fails closed.
    let nested = root.join("sub");
    fs::create_dir_all(&nested).unwrap();
    fs::write(
        nested.join("Cargo.toml"),
        "[package]\nname = \"sub\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(nested.join("library.toml"), library_toml).unwrap();
    let said = run(
        Command::new("snek")
            .args(["rs", "materialize", "sub"])
            .env("XDG_CACHE_HOME", &cache),
        false,
    );
    assert!(said.contains("outside Cargo package"), "{said}");
}
