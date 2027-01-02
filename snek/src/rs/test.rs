use crate::mir::{Kind, Mirs};
use crate::store::Limits;
use anyhow::Result;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

#[path = "../../build/translator.rs"]
mod translator;

/// `build.rs` has no `snek`, so both sides know where the MIR is.
#[test]
fn a_build_reads_what_snek_keeps() {
    let mirs = Mirs::new(&crate::caches().unwrap().join("snek"), Kind::Mir);
    let digest = snek::Digest::of(b"");
    let theirs = mir2rs::store().unwrap().join(format!("{digest}.rpkg.zst"));
    assert_eq!(mirs.path(digest), theirs);
}

#[test]
fn concurrent_writers_replace_the_whole_output() {
    let folder = tempfile::tempdir().unwrap();
    let out = folder.path().join("generated");
    let start = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for text in ["a", "b", "c", "d"] {
            let (out, start) = (&out, &start);
            scope.spawn(move || {
                let files = ["lib.rs", "mir.rs"]
                    .map(|name| (name.into(), text.into()))
                    .to_vec();
                start.wait();
                super::write_output(out, &files, false).unwrap();
            });
        }
    });
    assert_eq!(
        fs::read(out.join("lib.rs")).unwrap(),
        fs::read(out.join("mir.rs")).unwrap()
    );
}

/// An edit to the translator makes no proof stale, since nothing that proves has any of it.
#[test]
fn only_this_module_uses_the_translator() {
    let folder = crate::repo::Repo::find().unwrap().root.join("snek/src");
    let mut files: Vec<_> = std::fs::read_dir(folder)
        .unwrap()
        .map(|it| it.unwrap().path())
        .collect();
    files.retain(|it| it.extension().is_some_and(|it| it == "rs"));
    let uses = |it: &std::path::PathBuf| std::fs::read_to_string(it).unwrap().contains("mir2rs::");
    files.retain(uses);
    let names: Vec<_> = files
        .iter()
        .filter_map(|it| it.file_name()?.to_str())
        .collect();
    assert_eq!(names, ["rs.rs"]);
}

fn digest(root: &Path) -> String {
    translator::digest(root).unwrap().0
}

/// What an edit of the rest of `snek` leaves as it is, or each would write every crate's Rust again.
#[test]
fn the_digest_is_of_the_translator_alone() {
    let own: snek::Digest = super::TRANSLATOR.parse().unwrap();
    let root = crate::repo::Repo::find().unwrap().root;
    assert_eq!(own.to_string(), digest(&root), "build.rs ran too early");
    assert_eq!(
        super::TRANSLATOR,
        mir2rs::TRANSLATOR_DIGEST,
        "mir2rs::build() must share the exact same translator digest as snek rs"
    );

    let folder = tempfile::tempdir().unwrap();
    let write = |path: &str, text: &str| {
        let path = folder.path().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    };
    translator::digest(folder.path()).expect_err("there is no translator");
    for name in ["mir2rs", "rattle-ir", "rattle-lower", "snek-manifest"] {
        write(&format!("{name}/Cargo.toml"), "");
        write(&format!("{name}/src/lib.rs"), "mod deep;");
        write(&format!("{name}/src/deep/mod.rs"), "");
    }
    let mut before = digest(folder.path());
    assert_eq!(before.len(), 64);
    for path in ["snek/src/main.rs", "snek/Cargo.toml", "mir2rs/tests/all.rs"] {
        write(path, "new");
        assert_eq!(digest(folder.path()), before, "{path}");
    }
    write("mir2rs-rt/src/lib.rs", "new");
    write("mir2rs-rt/Cargo.toml", "new");
    for path in [
        "mir2rs/Cargo.toml",
        "mir2rs/src/new.rs",
        "rattle-ir/src/deep/mod.rs",
        "rattle-lower/src/lib.rs",
        "rattle-lower/Cargo.toml",
        "snek-manifest/src/lib.rs",
        "mir2rs-rt/src/lib.rs",
    ] {
        write(path, "newer");
        let after = digest(folder.path());
        assert_ne!(after, before, "{path}");
        before = after;
    }
}

#[test]
fn target_resolves_a_library_folder() {
    let repo = crate::repo::Repo::find().unwrap();
    let manifest = repo.manifest().unwrap();
    let target = super::target(&repo, &manifest, "ffi").unwrap();
    match target {
        super::Target::Library { folder, name } => {
            assert_eq!(folder, repo.root.join("ffi"));
            assert_eq!(name, "snek_moq");
        }
        super::Target::Crate { .. } => panic!("ffi is a library.toml folder"),
    }
}

#[test]
fn library_cache_key_includes_missing_mir_and_goal() {
    let one = super::LibraryCrate {
        name: "one".into(),
        manifest: b"[rs]\n".to_vec(),
        mir: None,
        trusted: String::new(),
    };
    let two = super::LibraryCrate {
        name: "two".into(),
        manifest: b"[rs]\n".to_vec(),
        mir: None,
        trusted: String::new(),
    };
    let first = super::library_key(b"name = \"lib\"", &[one], mir2rs::Goal::Speed);
    let second = super::library_key(b"name = \"lib\"", &[two], mir2rs::Goal::Speed);
    let size = super::library_key(
        b"name = \"lib\"",
        &[super::LibraryCrate {
            name: "one".into(),
            manifest: b"[rs]\n".to_vec(),
            mir: None,
            trusted: String::new(),
        }],
        mir2rs::Goal::Size,
    );
    assert_ne!(first, second);
    assert_ne!(first, size);
    let trusting = super::LibraryCrate {
        name: "one".into(),
        manifest: b"[rs]\n".to_vec(),
        mir: None,
        trusted: "none tls".into(),
    };
    let key = super::library_key(b"name = \"lib\"", &[trusting], mir2rs::Goal::Speed);
    assert_ne!(first, key);
}

#[test]
fn library_emit_is_compilable_and_reuses_the_warm_cache() -> Result<()> {
    let repo = crate::repo::Repo::find()?;
    let source = repo.root.join("ffi");
    let first = super::library_rust(&source, mir2rs::Goal::Speed, None)?;
    let second = super::library_rust(&source, mir2rs::Goal::Speed, None)?;
    assert_eq!(first, second);

    let out = tempfile::tempdir()?;
    for (name, text) in &first {
        fs::write(out.path().join(name), text)?;
    }
    let status = Command::new("rustc")
        .args(["--edition", "2024", "--crate-type", "lib"])
        .arg(out.path().join("lib.rs"))
        .arg("-o")
        .arg(out.path().join("liblibrary.rlib"))
        .status()?;
    assert!(status.success());
    Ok(())
}

#[test]
fn library_and_package_only_commands_refuse_their_misuse() {
    let limits = Limits {
        age: Duration::ZERO,
        size: 0,
    };
    let error = super::run(
        super::Task::Emit(super::Emit {
            programs: vec!["ffi".into()],
            out: None,
            export: vec!["anything".into()],
            size: false,
            map: false,
            allow_stale_mir: false,
            entries: Vec::new(),
        }),
        limits,
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("--export cannot be used"), "{error}");

    let error = super::run(
        super::Task::Emit(super::Emit {
            programs: vec!["slab".into(), "spike".into()],
            out: None,
            export: vec!["anything".into()],
            size: false,
            map: false,
            allow_stale_mir: false,
            entries: Vec::new(),
        }),
        limits,
    )
    .unwrap_err()
    .to_string();
    assert!(
        error.contains("--export cannot be used with multiple crates"),
        "{error}"
    );

    for task in [
        super::Task::Materialize {
            program: "ffi".into(),
        },
        super::Task::VerifyPackage {
            program: "ffi".into(),
        },
    ] {
        let error = super::run(task, limits).unwrap_err().to_string();
        assert!(error.contains("library.toml folder"), "{error}");
    }
}

/// The Rust of a program is worth less than its MIR if other Rust runs in the place of what the proof used.
#[test]
fn a_package_says_that_its_stand_ins_are_trusted() {
    let made = |rs: &str| super::Made {
        files: vec![("lib.rs".to_owned(), "mod api;\n".to_owned())],
        mir: snek::Digest::of(b"mir"),
        manifest: format!("[rs]\nexports = []\n{rs}"),
    };
    let root = |rs: &str| {
        let files = super::package::packaged(made(rs), "0").expect("a package");
        files[0].1.clone()
    };
    let word = rattle_lower::stand_ins::CONDITIONAL;
    assert!(root("stand-ins = { tls = \"ours::tls\" }").contains(word));
    assert!(!root("").contains("conditional"));
}

#[test]
fn write_output_gates_mir_map_and_removes_stale_map() {
    let folder = tempfile::tempdir().unwrap();
    let out = folder.path().join("generated");
    let files: super::cache::Files = [
        ("api.rs", "// api\n"),
        ("lib.rs", "// lib\n"),
        ("mir.rs", "// mir\n"),
        ("mir.map", "1 c::f\n0\n"),
        ("rt.rs", "// rt\n"),
        ("simd.rs", "// simd\n"),
    ]
    .map(|(name, text)| (name.to_owned(), text.to_owned()))
    .to_vec();

    // Default omits mir.map while writing all Rust files.
    super::write_output(&out, &files, false).unwrap();
    assert!(!out.join("mir.map").exists());
    for name in ["api.rs", "lib.rs", "mir.rs", "rt.rs", "simd.rs"] {
        assert!(out.join(name).is_file(), "missing {name}");
    }

    // --map includes mir.map beside mir.rs.
    super::write_output(&out, &files, true).unwrap();
    assert_eq!(
        fs::read_to_string(out.join("mir.map")).unwrap(),
        "1 c::f\n0\n"
    );

    // Re-running without --map removes any stale mir.map left behind.
    super::write_output(&out, &files, false).unwrap();
    assert!(!out.join("mir.map").exists());

    // Negative control: unowned files in --out are still refused.
    fs::write(out.join("foreign.txt"), "keep").unwrap();
    let error = super::write_output(&out, &files, false)
        .unwrap_err()
        .to_string();
    assert!(error.contains("does not own"), "{error}");
}

#[test]
fn cached_map_matches_only_exact_mir_rs() {
    let repo = crate::repo::Repo::find().unwrap();
    let folder = repo.root.join("rattle/spike");
    let mir = crate::mir::committed(&folder).unwrap();
    let manifest = fs::read_to_string(folder.join("snek.toml")).unwrap();
    let trusted = super::trusted(&folder).unwrap();
    let key = super::crate_key(mir, &manifest, &trusted, mir2rs::Goal::Speed, None);

    let cache_dir = tempfile::tempdir().unwrap();
    let files: super::cache::Files = [
        ("api.rs", "// api\n"),
        ("lib.rs", "// lib\n"),
        ("mir.rs", "// exact mir\n"),
        ("mir.map", "1 spike::sum\n0\n"),
        ("rt.rs", "// rt\n"),
        ("simd.rs", "// simd\n"),
    ]
    .map(|(name, text)| (name.to_owned(), text.to_owned()))
    .to_vec();
    super::cache::Cache::new(cache_dir.path())
        .put(key, &files)
        .unwrap();

    assert_eq!(
        super::cached_map_in(cache_dir.path(), &folder, "// exact mir\n").unwrap(),
        Some("1 spike::sum\n0\n".to_owned())
    );
    // Negative control: a different mir.rs never reuses the cached mir.map.
    assert_eq!(
        super::cached_map_in(cache_dir.path(), &folder, "// other mir\n").unwrap(),
        None
    );
}
