//! End-to-end tests for `snek fuzz` (libFuzzer coverage-guided fuzzing, crash minimization,
//! corpus merge, deterministic replay, `--with-rs` parity, and fail-closed guards).
//!
//! Strictly **tested only**: nothing here is proven. Needs the pinned Rattle toolchain and LLVM 23
//! compiler-rt (`nix develop .#llvm`), so plain `cargo test` leaves it ignored; `[tests.snek-fuzz]`
//! in `quest.toml` runs it deterministically with fixed `--runs` and `--seed`.
#![cfg(all(unix, feature = "llvm"))]

use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

struct FuzzRepo(TempDir);

impl FuzzRepo {
    fn new(crates: &[(&str, &str)]) -> Self {
        let it = FuzzRepo(TempDir::new().unwrap());
        it.write("snek.toml", "repository = \"example/fuzz-test\"\n");
        for (name, lib_rt) in crates {
            it.write(&format!("rattle/{name}/snek.toml"), "");
            it.write(&format!("rattle/{name}/src/lib.rt"), lib_rt);
        }
        it
    }

    fn at(&self) -> &Path {
        self.0.path()
    }

    fn write(&self, path: &str, bytes: impl AsRef<[u8]>) -> PathBuf {
        let full = self.at().join(path);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(&full, bytes).unwrap();
        full
    }

    fn fuzz_raw(&self, words: &[&str], extra_path: Option<&Path>) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_snek"));
        cmd.env_remove("CARGO_MANIFEST_DIR").current_dir(self.at());
        if let Some(dir) = extra_path {
            let existing = std::env::var_os("PATH").unwrap_or_default();
            let joined = std::env::join_paths(
                std::iter::once(dir.to_path_buf()).chain(std::env::split_paths(&existing)),
            )
            .unwrap();
            cmd.env("PATH", joined);
        }
        cmd.arg("fuzz").args(words).output().unwrap()
    }

    fn fuzz_json(&self, words: &[&str]) -> (i32, Value, String) {
        let out = self.fuzz_raw(&[words, &["--json"]].concat(), None);
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        let value: Value = serde_json::from_str(&stdout).unwrap_or_else(|err| {
            panic!("invalid JSON ({err}):\nstdout:\n{stdout}\nstderr:\n{stderr}")
        });
        (out.status.code().unwrap_or(-1), value, stderr)
    }
}

const SAMPLE_RT: &str = r#"
pub fn parse_safe(data: &[u8]) {
    let mut acc: u8 = 0;
    if data.len() >= 1 && data[0] == 83 {
        acc = acc.wrapping_add(1);
        if data.len() >= 2 && data[1] == 78 {
            acc = acc.wrapping_add(2);
            if data.len() >= 3 && data[2] == 69 {
                acc = acc.wrapping_add(4);
            }
        }
    }
    let mut i: usize = 0;
    while i < data.len() {
        acc = acc.wrapping_add(data[i]);
        i = i.wrapping_add(1);
    }
    let _ = acc;
}

pub fn parse_magic_crash(data: &[u8]) {
    if data.len() >= 3 {
        if data[0] == 83 {
            if data[1] == 78 {
                if data[2] == 69 {
                    assert!(false);
                }
            }
        }
    }
}

pub fn wrong_sig(x: u32) -> u32 {
    x
}
"#;

const ARITH_RT: &str = r#"
pub fn buggy_add(data: &[u8]) {
    if data.len() >= 2 {
        let a: u8 = data[0];
        let b: u8 = data[1];
        if a == 200 && b == 100 {
            let sum: u8 = a + b;
            let _ = sum;
        }
    }
}

pub fn safe_add(data: &[u8]) {
    if data.len() >= 2 {
        let a: u8 = data[0];
        let b: u8 = data[1];
        if a == 200 && b == 100 {
            let sum: u8 = a.wrapping_add(b);
            let _ = sum;
        }
    }
}
"#;

const OOB_RT: &str = r#"
pub fn buggy_oob(data: &[u8]) {
    let mut buf: Vec<u8> = Vec::new();
    buf.push(1);
    buf.push(2);
    buf.push(3);
    buf.push(4);
    if data.len() >= 1 && data[0] == 90 {
        let ptr: *mut u8 = buf.as_mut_ptr().wrapping_add(32);
        unsafe {
            *ptr = 1;
        }
    }
}

pub fn safe_in_bounds(data: &[u8]) {
    let mut buf: Vec<u8> = Vec::new();
    buf.push(1);
    buf.push(2);
    buf.push(3);
    buf.push(4);
    if data.len() >= 1 && data[0] == 90 {
        let ptr: *mut u8 = buf.as_mut_ptr().wrapping_add(3);
        unsafe {
            *ptr = 1;
        }
    }
}
"#;

const BOUNDS_RT: &str = r#"
pub fn hang_on_trigger(data: &[u8]) {
    if data.len() >= 1 && data[0] == 170 {
        let mut x: u64 = 0;
        while x < 1 {
            x = x.wrapping_add(0);
        }
    }
}
"#;

/// Positive fuzz target: coverage-guided discovery of a multi-byte branch within a bounded
/// deterministic run, crash minimization, corpus merge deduplication, and deterministic `--replay`
/// including `--with-rs` `mir2rs` parity.
#[test]
#[ignore = "needs the toolchain and LLVM 23 compiler-rt"]
fn positive_coverage_merge_minimize_and_replay_with_rs() {
    let repo = FuzzRepo::new(&[("sample", SAMPLE_RT)]);
    let corpus = repo.at().join("corpus");
    let artifacts = repo.at().join("artifacts");

    // 1. Coverage-guided execution discovers the 3-byte branch ("SNE") within bounded runs + fixed seed.
    let (code, summary, stderr) = repo.fuzz_json(&[
        "sample",
        "parse_magic_crash",
        "--runs",
        "50000",
        "--seed",
        "1",
        "--max-len",
        "16",
        "--rss-limit-mb",
        "1024",
        "--corpus",
        corpus.to_str().unwrap(),
        "--artifacts",
        artifacts.to_str().unwrap(),
    ]);
    assert_eq!(code, 1, "expected crash discovery:\n{summary}\n{stderr}");
    assert_eq!(summary["verification_tier"], "tested");
    assert_eq!(
        summary["instrumentation"]["rattle_mir"],
        "ASan + mir2llvm checked facts (Rattle MIR)"
    );
    assert_eq!(
        summary["instrumentation"]["c_runtime"],
        "ASan + UBSan (C runtime/shims)"
    );
    assert!(summary["instrumentation"]["coverage"].is_string());
    let found_artifacts = summary["artifacts"].as_array().unwrap();
    assert!(
        !found_artifacts.is_empty(),
        "expected crash artifact in {summary}"
    );
    let crash_path = PathBuf::from(found_artifacts[0].as_str().unwrap());
    let crash_bytes = fs::read(&crash_path).unwrap();
    assert!(
        crash_bytes.starts_with(b"SNE"),
        "expected crash input starting with SNE, got {crash_bytes:?}"
    );

    // 1b. Re-running into the same artifacts directory still reports the crash artifact in JSON.
    let (code, repeat_summary, stderr) = repo.fuzz_json(&[
        "sample",
        "parse_magic_crash",
        "--runs",
        "50000",
        "--seed",
        "1",
        "--max-len",
        "16",
        "--rss-limit-mb",
        "1024",
        "--corpus",
        corpus.to_str().unwrap(),
        "--artifacts",
        artifacts.to_str().unwrap(),
    ]);
    assert_eq!(
        code, 1,
        "expected repeat crash:\n{repeat_summary}\n{stderr}"
    );
    assert!(
        !repeat_summary["artifacts"].as_array().unwrap().is_empty(),
        "repeat crash into reused --artifacts must still report artifact: {repeat_summary}"
    );

    // 2. Crash minimization shrinks a padded crashing seed down to the 3-byte trigger, and
    //    never deletes its input or prior artifacts (even when input lives inside --artifacts or
    //    a later minimization fails).
    let min_dir = repo.at().join("min_artifacts");
    let padded_crash = repo.write(
        "min_artifacts/minimized-crash",
        b"SNE_extra_padding_bytes_123456",
    );
    let (code, min_summary, stderr) = repo.fuzz_json(&[
        "sample",
        "parse_magic_crash",
        "--minimize",
        padded_crash.to_str().unwrap(),
        "--runs",
        "2000",
        "--seed",
        "1",
        "--rss-limit-mb",
        "1024",
        "--artifacts",
        min_dir.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "minimize failed:\n{min_summary}\n{stderr}");
    assert!(
        padded_crash.is_file(),
        "minimization must not delete its input crash file"
    );
    let min_artifacts = min_summary["artifacts"].as_array().unwrap();
    assert!(!min_artifacts.is_empty(), "{min_summary}");
    let min_path = PathBuf::from(min_artifacts[0].as_str().unwrap());
    let minimized_bytes = fs::read(&min_path).unwrap();
    assert!(
        minimized_bytes.len() <= 3 && minimized_bytes == b"SNE",
        "expected minimized crash `SNE`, got {minimized_bytes:?}"
    );
    // Failed minimization of a non-crashing seed preserves the previously published artifact.
    let non_crash = repo.write("non_crash.bin", b"not_a_crash");
    let (fail_min_code, _, _) = repo.fuzz_json(&[
        "sample",
        "parse_magic_crash",
        "--minimize",
        non_crash.to_str().unwrap(),
        "--runs",
        "20",
        "--seed",
        "1",
        "--rss-limit-mb",
        "1024",
        "--artifacts",
        min_dir.to_str().unwrap(),
    ]);
    assert_eq!(fail_min_code, 1, "non-crashing input should fail minimize");
    assert!(
        min_path.is_file(),
        "failed minimization must preserve prior minimized artifact"
    );

    // 3. Corpus merge deduplicates redundant seeds into a smaller merged corpus.
    let in1 = repo.at().join("merge_in1");
    let in2 = repo.at().join("merge_in2");
    let merged = repo.at().join("merge_out");
    repo.write("merge_in1/s0", b"");
    repo.write("merge_in1/s1", b"S");
    repo.write("merge_in1/s2", b"SN");
    repo.write("merge_in1/s3", b"SNE");
    // Duplicates and equivalent coverage inputs in second directory:
    repo.write("merge_in2/d0", b"");
    repo.write("merge_in2/d1", b"S");
    repo.write("merge_in2/d2", b"SN");
    repo.write("merge_in2/d3", b"SNE");
    repo.write("merge_in2/d4", b"SNE_dup_a");
    repo.write("merge_in2/d5", b"SNE_dup_b");
    let (code, merge_summary, stderr) = repo.fuzz_json(&[
        "sample",
        "parse_safe",
        "--merge",
        merged.to_str().unwrap(),
        "--corpus",
        in1.to_str().unwrap(),
        "--corpus",
        in2.to_str().unwrap(),
        "--rss-limit-mb",
        "1024",
    ]);
    assert_eq!(code, 0, "merge failed:\n{merge_summary}\n{stderr}");
    let merged_count = fs::read_dir(&merged).unwrap().count();
    assert!(
        merged_count > 0 && merged_count < 10,
        "expected deduplicated corpus (0 < count < 10), got {merged_count}"
    );

    // 4. Deterministic replay + `--with-rs` parity passes on all merged seeds in sorted order.
    let (code, replay_summary, stderr) = repo.fuzz_json(&[
        "sample",
        "parse_safe",
        "--replay",
        merged.to_str().unwrap(),
        "--with-rs",
        "--rss-limit-mb",
        "1024",
    ]);
    assert_eq!(
        code, 0,
        "replay --with-rs failed:\n{replay_summary}\n{stderr}"
    );
    assert_eq!(replay_summary["verification_tier"], "tested");
    assert_eq!(replay_summary["mode"], "replay");
    assert_eq!(replay_summary["status"], "passed");
    assert_eq!(
        replay_summary["seeds_executed"].as_u64(),
        Some(merged_count as u64)
    );
    assert_eq!(replay_summary["with_rs"]["enabled"], true);
    assert_eq!(replay_summary["with_rs"]["status"], "passed");
    assert_eq!(
        replay_summary["with_rs"]["seeds_executed"].as_u64(),
        Some(merged_count as u64)
    );
}

/// Planted strict arithmetic overflow with ZERO out-of-bounds memory access:
/// fails under `snek fuzz` (via `NativeOptions::is_checked`) and under `--replay --with-rs`,
/// while the clean target without the bug passes both.
#[test]
#[ignore = "needs the toolchain and LLVM 23 compiler-rt"]
fn planted_strict_arithmetic_overflow_without_oob_is_caught_and_clean_passes() {
    let repo = FuzzRepo::new(&[("arith", ARITH_RT)]);
    let artifacts = repo.at().join("artifacts");

    let (code, summary, stderr) = repo.fuzz_json(&[
        "arith",
        "buggy_add",
        "--runs",
        "50000",
        "--seed",
        "1",
        "--max-len",
        "8",
        "--rss-limit-mb",
        "1024",
        "--artifacts",
        artifacts.to_str().unwrap(),
    ]);
    assert_eq!(
        code, 1,
        "expected is_checked to catch strict u8 overflow:\n{summary}\n{stderr}"
    );
    assert!(
        stderr.contains("mir2llvm: a fact doesn't hold"),
        "expected checked-fact failure message in stderr:\n{stderr}"
    );
    let found = summary["artifacts"].as_array().unwrap();
    assert!(!found.is_empty(), "expected crash artifact: {summary}");
    let crash = found[0].as_str().unwrap();

    // Deterministic directory replay + --with-rs catches a plain corpus seed and saves a
    // crash reproducer into `--artifacts`.
    let replay_corpus = repo.at().join("replay_corpus");
    let replay_artifacts = repo.at().join("replay_artifacts");
    repo.write("replay_corpus/00_safe", [10_u8, 20_u8]);
    repo.write("replay_corpus/01_overflow", [200_u8, 100_u8]);
    let (code, replay, stderr) = repo.fuzz_json(&[
        "arith",
        "buggy_add",
        "--replay",
        replay_corpus.to_str().unwrap(),
        "--artifacts",
        replay_artifacts.to_str().unwrap(),
        "--with-rs",
        "--rss-limit-mb",
        "1024",
    ]);
    assert_eq!(
        code, 1,
        "expected replay to reproduce overflow:\n{replay}\n{stderr}"
    );
    assert_eq!(replay["status"], "failed");
    assert_eq!(replay["with_rs"]["status"], "failed");
    assert!(
        replay["failing_seed"]
            .as_str()
            .is_some_and(|s| s.ends_with("01_overflow")),
        "{replay}"
    );
    let saved_replay_artifacts = replay["artifacts"].as_array().unwrap();
    assert!(
        !saved_replay_artifacts.is_empty(),
        "replay failure must save crash reproducer into --artifacts: {replay}"
    );
    let saved_bytes = fs::read(saved_replay_artifacts[0].as_str().unwrap()).unwrap();
    assert_eq!(saved_bytes, [200_u8, 100_u8]);

    // Negative control: clean target without the overflow passes both fuzzing and replay.
    let (code, clean_fuzz, stderr) = repo.fuzz_json(&[
        "arith",
        "safe_add",
        "--runs",
        "500",
        "--seed",
        "1",
        "--max-len",
        "8",
        "--rss-limit-mb",
        "1024",
    ]);
    assert_eq!(code, 0, "clean target fuzz failed:\n{clean_fuzz}\n{stderr}");
    let (code, clean_replay, stderr) = repo.fuzz_json(&[
        "arith",
        "safe_add",
        "--replay",
        crash,
        "--with-rs",
        "--rss-limit-mb",
        "1024",
    ]);
    assert_eq!(
        code, 0,
        "clean target replay failed:\n{clean_replay}\n{stderr}"
    );
}

/// Planted out-of-bounds memory access:
/// caught by LLVM AddressSanitizer in both `snek fuzz` and `snek fuzz --replay`,
/// while the in-bounds control passes both.
#[test]
#[ignore = "needs the toolchain and LLVM 23 compiler-rt"]
fn planted_out_of_bounds_access_is_caught_by_asan_and_clean_passes() {
    let repo = FuzzRepo::new(&[("oob", OOB_RT)]);
    let artifacts = repo.at().join("artifacts");

    let (code, summary, stderr) = repo.fuzz_json(&[
        "oob",
        "buggy_oob",
        "--runs",
        "10000",
        "--seed",
        "1",
        "--max-len",
        "8",
        "--rss-limit-mb",
        "1024",
        "--artifacts",
        artifacts.to_str().unwrap(),
    ]);
    assert_eq!(
        code, 1,
        "expected ASan to catch heap OOB:\n{summary}\n{stderr}"
    );
    assert!(
        stderr.contains("AddressSanitizer") && stderr.contains("heap-buffer-overflow"),
        "expected ASan heap-buffer-overflow report:\n{stderr}"
    );
    let found = summary["artifacts"].as_array().unwrap();
    assert!(!found.is_empty(), "expected crash artifact: {summary}");
    let crash = found[0].as_str().unwrap();

    // Deterministic replay reproduces the ASan OOB failure.
    let (code, replay, stderr) = repo.fuzz_json(&[
        "oob",
        "buggy_oob",
        "--replay",
        crash,
        "--rss-limit-mb",
        "1024",
    ]);
    assert_eq!(code, 1, "expected replay to catch OOB:\n{replay}\n{stderr}");
    assert!(
        stderr.contains("AddressSanitizer"),
        "expected ASan report in replay stderr:\n{stderr}"
    );
    assert!(replay["failing_seed"].is_string(), "{replay}");

    // Negative control: in-bounds access passes both fuzzing and replay.
    let (code, clean_fuzz, stderr) = repo.fuzz_json(&[
        "oob",
        "safe_in_bounds",
        "--runs",
        "500",
        "--seed",
        "1",
        "--max-len",
        "8",
        "--rss-limit-mb",
        "1024",
    ]);
    assert_eq!(code, 0, "clean OOB control failed:\n{clean_fuzz}\n{stderr}");
    let (code, clean_replay, stderr) = repo.fuzz_json(&[
        "oob",
        "safe_in_bounds",
        "--replay",
        crash,
        "--rss-limit-mb",
        "1024",
    ]);
    assert_eq!(
        code, 0,
        "clean OOB replay control failed:\n{clean_replay}\n{stderr}"
    );
}

/// Guards for missing `libclang_rt.fuzzer` and unsupported targets fail closed by name,
/// and pass when the runtime and supported host target are present.
#[test]
#[ignore = "needs the toolchain and LLVM 23 compiler-rt"]
fn missing_fuzzer_runtime_and_unsupported_targets_fail_closed() {
    let repo = FuzzRepo::new(&[("sample", SAMPLE_RT)]);

    // 1. Missing `libclang_rt.fuzzer`: wrapper passes `--version` from real clang, but returns an
    // unresolved bare filename for `libclang_rt.fuzzer*` (simulating a stripped LLVM bundle).
    let real_clang = Command::new("which")
        .arg("clang")
        .output()
        .expect("which clang");
    assert!(real_clang.status.success(), "clang must be on PATH");
    let real_clang = String::from_utf8(real_clang.stdout)
        .unwrap()
        .trim()
        .to_owned();

    let fake_bin = repo.at().join("fake-bin");
    fs::create_dir_all(&fake_bin).unwrap();
    let fake_clang = fake_bin.join("clang");
    let script = format!(
        "#!/bin/sh\nfor arg in \"$@\"; do\n  case \"$arg\" in\n    -print-file-name=libclang_rt.fuzzer*)\n      echo \"${{arg#-print-file-name=}}\"\n      exit 0\n      ;;\n  esac\ndone\nexec \"{real_clang}\" \"$@\"\n"
    );
    fs::write(&fake_clang, script).unwrap();
    fs::set_permissions(&fake_clang, fs::Permissions::from_mode(0o755)).unwrap();

    let missing_rt = repo.fuzz_raw(
        &["sample", "parse_safe", "--runs", "10", "--seed", "1"],
        Some(&fake_bin),
    );
    assert!(
        !missing_rt.status.success(),
        "expected failure when libclang_rt.fuzzer is missing"
    );
    let err = String::from_utf8_lossy(&missing_rt.stderr);
    assert!(
        err.contains("libclang_rt.fuzzer"),
        "expected diagnostic naming libclang_rt.fuzzer, got:\n{err}"
    );

    // 2. Unsupported and cross-host targets fail closed by name.
    let cross_target = if cfg!(target_os = "macos") {
        "linux-x64"
    } else {
        "mac-arm64"
    };
    for target in ["wasm32", "windows-x64", cross_target] {
        let out = repo.fuzz_raw(
            &[
                "sample",
                "parse_safe",
                "--target",
                target,
                "--runs",
                "10",
                "--seed",
                "1",
            ],
            None,
        );
        assert!(
            !out.status.success(),
            "expected refusal for unsupported target `{target}`"
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains(target),
            "expected error naming `{target}`, got:\n{err}"
        );
    }

    // 3. Control: with real `libclang_rt.fuzzer` on the host target, the same target passes.
    let (code, ok, stderr) = repo.fuzz_json(&[
        "sample",
        "parse_safe",
        "--runs",
        "20",
        "--seed",
        "1",
        "--rss-limit-mb",
        "1024",
    ]);
    assert_eq!(code, 0, "control run failed:\n{ok}\n{stderr}");
}

/// Resource bounds (per-seed timeout, max input size, zero RSS refusal) and invalid inputs
/// (empty replay dir, wrong target signature) fail closed.
#[test]
#[ignore = "needs the toolchain and LLVM 23 compiler-rt"]
fn resource_bounds_and_invalid_inputs_fail_closed() {
    let repo = FuzzRepo::new(&[("sample", SAMPLE_RT), ("bounds", BOUNDS_RT)]);

    // 1. Per-seed timeout kills an infinite-loop seed during deterministic replay.
    let hang_seed = repo.write("hang_seed.bin", [0xaa_u8]);
    let (code, hang_res, _stderr) = repo.fuzz_json(&[
        "bounds",
        "hang_on_trigger",
        "--replay",
        hang_seed.to_str().unwrap(),
        "--timeout",
        "1",
        "--rss-limit-mb",
        "1024",
    ]);
    assert_eq!(
        code, 1,
        "expected timeout failure on hanging seed: {hang_res}"
    );
    assert_eq!(hang_res["status"], "failed");

    // Control: non-triggering seed passes under the same 1s timeout.
    let safe_seed = repo.write("safe_seed.bin", [0x01_u8]);
    let (code, ok_res, stderr) = repo.fuzz_json(&[
        "bounds",
        "hang_on_trigger",
        "--replay",
        safe_seed.to_str().unwrap(),
        "--timeout",
        "1",
        "--rss-limit-mb",
        "1024",
    ]);
    assert_eq!(code, 0, "control seed failed:\n{ok_res}\n{stderr}");

    // 2. Oversized seed (> --max-len) is rejected in replay without publishing a crash artifact.
    let big_seed = repo.write("big_seed.bin", b"0123456789");
    let big_artifacts = repo.at().join("big_artifacts");
    let (code, big_res, stderr) = repo.fuzz_json(&[
        "sample",
        "parse_safe",
        "--replay",
        big_seed.to_str().unwrap(),
        "--artifacts",
        big_artifacts.to_str().unwrap(),
        "--max-len",
        "4",
        "--rss-limit-mb",
        "1024",
    ]);
    assert_eq!(
        code, 1,
        "expected oversized seed rejection:\n{big_res}\n{stderr}"
    );
    assert_eq!(
        big_res["artifacts"].as_array().unwrap().len(),
        0,
        "rejected oversized seed must not be copied into --artifacts: {big_res}"
    );
    assert_eq!(big_res["seeds_executed"].as_u64(), Some(0));

    // 2b. `--artifacts` pointing to an existing regular file fails closed upfront.
    let bad_artifacts_file = repo.write("not_a_dir.txt", b"occupied");
    let bad_artifacts = repo.fuzz_raw(
        &[
            "sample",
            "parse_safe",
            "--runs",
            "10",
            "--seed",
            "1",
            "--artifacts",
            bad_artifacts_file.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        !bad_artifacts.status.success(),
        "expected refusal when --artifacts points to an existing file"
    );

    // 3. Wrong target signature fails closed.
    let wrong = repo.fuzz_raw(
        &["sample", "wrong_sig", "--runs", "10", "--seed", "1"],
        None,
    );
    assert!(!wrong.status.success(), "expected wrong signature refusal");
    let err = String::from_utf8_lossy(&wrong.stderr);
    assert!(err.contains("fn(&[u8])"), "got:\n{err}");

    // 4. Empty replay directory fails closed.
    let empty_dir = repo.at().join("empty_corpus");
    fs::create_dir_all(&empty_dir).unwrap();
    let empty = repo.fuzz_raw(
        &[
            "sample",
            "parse_safe",
            "--replay",
            empty_dir.to_str().unwrap(),
        ],
        None,
    );
    assert!(!empty.status.success(), "expected empty replay dir refusal");

    // 5. `--rss-limit-mb 0` fails closed.
    let zero_rss = repo.fuzz_raw(
        &[
            "sample",
            "parse_safe",
            "--runs",
            "10",
            "--seed",
            "1",
            "--rss-limit-mb",
            "0",
        ],
        None,
    );
    assert!(
        !zero_rss.status.success(),
        "expected zero RSS limit refusal"
    );

    // 6. Reachable declared `[rs.stand-ins]` fails closed instead of fuzzing a proof model.
    let stand_in_repo = FuzzRepo(TempDir::new().unwrap());
    stand_in_repo.write("snek.toml", "repository = \"example/stand-in-test\"\n");
    stand_in_repo.write("rattle/fake_clock/snek.toml", "model-only = true\n");
    stand_in_repo.write(
        "rattle/fake_clock/src/lib.rt",
        "pub fn now() -> u64 { 42 }\n",
    );
    stand_in_repo.write(
        "rattle/caller/snek.toml",
        "deps = [\"fake_clock\"]\n[rs]\nexports = [\"caller::fuzz_clock\"]\n[rs.stand-ins]\nfake_clock = \"stand_ins::clock\"\n",
    );
    stand_in_repo.write(
        "rattle/caller/src/lib.rt",
        "pub fn fuzz_clock(data: &[u8]) { let _ = data.len().wrapping_add(fake_clock::now() as usize); }\n",
    );
    let seed = stand_in_repo.write("seed.bin", b"hi");
    let refused = stand_in_repo.fuzz_raw(
        &["caller", "fuzz_clock", "--replay", seed.to_str().unwrap()],
        None,
    );
    assert!(
        !refused.status.success(),
        "expected stand-in target to fail closed"
    );
    let err = String::from_utf8_lossy(&refused.stderr);
    assert!(
        err.contains("fake_clock") && err.contains("stands in"),
        "expected stand-in refusal naming fake_clock, got:\n{err}"
    );
}
