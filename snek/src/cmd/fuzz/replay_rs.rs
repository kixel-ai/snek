//! Deterministic `mir2rs` replay backend for `snek fuzz --replay --with-rs`.
//!
//! Compiles the same Rattle MIR target via `mir2rs` with Rust debug assertions and overflow
//! checks enabled, and replays the exact same sorted seed manifest under the same per-seed
//! timeout, max input size, and RSS memory limits. Tested only; proves nothing.

use super::{BoundedRun, ReplayStatus, read_replay_status, run_bounded};
use anyhow::{Context, Result, anyhow, bail, ensure};
use rattle_ir::syntax::Program;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Rust replay harness template. `%ENTRY%` is replaced by `rattle_lower::library::short(entry)`.
const REPLAY_RS_MAIN: &str = r#"mod mir;
mod rt;
mod simd;

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::process;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

#[cfg(unix)]
use std::os::unix::fs::FileExt;

#[cfg(unix)]
unsafe extern "C" {
    fn alarm(seconds: u32) -> u32;
}

/// Matches `mir2rs`'s layout for `&[u8]` (`core::slice::RefSlice<u8>`).
#[repr(C)]
struct Slice {
    start: *const u8,
    len: usize,
}

fn current_rss_bytes() -> u64 {
    let mut max_bytes: u64 = 0;
    #[cfg(target_os = "linux")]
    {
        if let Ok(status) = fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line
                    .strip_prefix("VmRSS:")
                    .or_else(|| line.strip_prefix("VmHWM:"))
                    && let Some(kb) = rest
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                {
                    max_bytes = max_bytes.max(kb.saturating_mul(1024));
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        #[repr(C)]
        struct Timeval {
            tv_sec: i64,
            tv_usec: i32,
            _pad: i32,
        }
        #[repr(C)]
        struct Rusage {
            ru_utime: Timeval,
            ru_stime: Timeval,
            ru_maxrss: i64,
            _rest: [i64; 13],
        }
        unsafe extern "C" {
            fn getrusage(who: i32, usage: *mut Rusage) -> i32;
        }
        let mut usage = std::mem::MaybeUninit::<Rusage>::zeroed();
        if unsafe { getrusage(0, usage.as_mut_ptr()) } == 0 {
            let ru = unsafe { usage.assume_init() };
            if ru.ru_maxrss > 0 {
                max_bytes = max_bytes.max(ru.ru_maxrss as u64);
            }
        }
    }
    max_bytes
}

fn check_rss(limit_bytes: u64) {
    if limit_bytes > 0 && current_rss_bytes() > limit_bytes {
        let _ = writeln!(std::io::stderr(), "ERROR: snek fuzz --with-rs replay RSS limit exceeded");
        process::exit(77);
    }
}

const STATUS_RUNNING: u64 = 1;
const STATUS_DONE: u64 = 2;
const STATUS_REJECTED: u64 = 3;

fn record_status(status: &File, state: u64, value: u64) {
    let mut bytes = [0_u8; 16];
    bytes[..8].copy_from_slice(&state.to_le_bytes());
    bytes[8..].copy_from_slice(&value.to_le_bytes());
    #[cfg(unix)]
    {
        let _ = status.write_all_at(&bytes, 0);
    }
    #[cfg(not(unix))]
    {
        let _ = (status, bytes);
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 5 {
        eprintln!("usage: replay_rs MANIFEST TIMEOUT_SECS RSS_LIMIT_MB MAX_LEN STATUS_FILE");
        process::exit(2);
    }
    let manifest_path = &args[0];
    let timeout_secs: u32 = match args[1].parse::<u32>() {
        Ok(v) if v > 0 => v,
        _ => {
            eprintln!("ERROR: invalid timeout `{}`", args[1]);
            process::exit(2);
        }
    };
    let rss_limit_mb: u64 = match args[2].parse::<u64>() {
        Ok(v) if v > 0 => v,
        _ => {
            eprintln!("ERROR: invalid rss_limit_mb `{}`", args[2]);
            process::exit(2);
        }
    };
    let max_len: u64 = match args[3].parse::<u64>() {
        Ok(v) if v > 0 => v,
        _ => {
            eprintln!("ERROR: invalid max_len `{}`", args[3]);
            process::exit(2);
        }
    };
    let status_path = &args[4];
    let status_file = match OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(status_path)
    {
        Ok(f) => f,
        Err(err) => {
            eprintln!("ERROR: cannot open status file `{status_path}`: {err}");
            process::exit(2);
        }
    };
    let manifest = match fs::read(manifest_path) {
        Ok(bytes) if !bytes.is_empty() => bytes,
        Ok(_) => {
            eprintln!("ERROR: replay manifest is empty");
            process::exit(2);
        }
        Err(err) => {
            eprintln!("ERROR: cannot read manifest `{manifest_path}`: {err}");
            process::exit(2);
        }
    };

    let rss_limit_bytes = rss_limit_mb.saturating_mul(1024 * 1024);
    let done = Arc::new(AtomicBool::new(false));
    let done_bg = Arc::clone(&done);
    let watchdog = thread::spawn(move || {
        while !done_bg.load(Ordering::Relaxed) {
            check_rss(rss_limit_bytes);
            thread::sleep(Duration::from_millis(50));
        }
    });

    let mut executed: u64 = 0;
    for raw in manifest.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let seed_str = match std::str::from_utf8(raw) {
            Ok(s) => s,
            Err(_) => {
                eprintln!("ERROR: non-UTF-8 seed path in manifest");
                process::exit(2);
            }
        };
        let seed_path = Path::new(seed_str);
        record_status(&status_file, STATUS_REJECTED, executed);
        let meta = match fs::symlink_metadata(seed_path) {
            Ok(m) => m,
            Err(err) => {
                eprintln!("ERROR: cannot stat seed `{seed_str}`: {err}");
                process::exit(1);
            }
        };
        if !meta.file_type().is_file() {
            eprintln!("ERROR: seed `{seed_str}` is not a regular file");
            process::exit(1);
        }
        if meta.len() > max_len {
            eprintln!(
                "ERROR: seed `{seed_str}` exceeds max input length ({} > {max_len} bytes)",
                meta.len()
            );
            process::exit(1);
        }
        let file = match File::open(seed_path) {
            Ok(f) => f,
            Err(err) => {
                eprintln!("ERROR: cannot open seed `{seed_str}`: {err}");
                process::exit(1);
            }
        };
        let mut bytes = Vec::new();
        if let Err(err) = file.take(max_len.saturating_add(1)).read_to_end(&mut bytes) {
            eprintln!("ERROR: cannot read seed `{seed_str}`: {err}");
            process::exit(1);
        }
        if (bytes.len() as u64) > max_len {
            eprintln!(
                "ERROR: seed `{seed_str}` exceeds max input length ({} > {max_len} bytes)",
                bytes.len()
            );
            process::exit(1);
        }
        let slice = Slice {
            start: bytes.as_ptr(),
            len: bytes.len(),
        };
        record_status(&status_file, STATUS_RUNNING, executed);
        #[cfg(unix)]
        unsafe {
            alarm(timeout_secs);
        }
        // SAFETY: `mir2llvm::fuzz::translate` verified the entry signature is `fn(&[u8]) -> ()`
        // and `bytes` remains alive for the duration of the call with a non-null `as_ptr()`.
        unsafe {
            mir::%ENTRY%(std::mem::transmute(slice));
        }
        #[cfg(unix)]
        unsafe {
            alarm(0);
        }
        check_rss(rss_limit_bytes);
        executed = executed.saturating_add(1);
    }

    done.store(true, Ordering::Relaxed);
    let _ = watchdog.join();
    record_status(&status_file, STATUS_DONE, executed);
}
"#;

pub(super) struct RsReplayOutcome {
    pub(super) passed: bool,
    pub(super) exit_code: i32,
    pub(super) seeds_executed: u64,
    pub(super) failing_seed: Option<PathBuf>,
    pub(super) target_crashed: bool,
    pub(super) stderr: String,
}

/// Translates `entry` with `mir2rs`, builds a deterministic Rust replay binary with debug and
/// overflow checks enabled, and replays the sorted `seeds` manifest under the same limits.
#[allow(clippy::too_many_arguments)]
pub(super) fn run_rs_replay(
    program: &Program,
    entry: &str,
    work_dir: &Path,
    run_dir: &Path,
    manifest_file: &Path,
    seeds: &[PathBuf],
    timeout_secs: u64,
    rss_limit_mb: u64,
    max_len: u64,
    wall_limit: Duration,
    cpu_limit_secs: u64,
) -> Result<RsReplayOutcome> {
    let rs_dir = work_dir.join("rs");
    fs::create_dir_all(&rs_dir)?;
    let mir_rs = mir2rs::translate_for_testing(program, &[entry.to_owned()])
        .map_err(|it| anyhow!("mir2rs replay translation failed for `{entry}`: {it}"))?;
    let short_name = rattle_lower::library::short(entry);
    ensure!(
        !short_name.is_empty()
            && short_name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_'),
        "invalid mir2rs replay entry identifier `{short_name}`"
    );

    fs::write(rs_dir.join("mir.rs"), mir_rs)?;
    for (name, text) in mir2rs::runtime() {
        fs::write(rs_dir.join(name), text)?;
    }
    let main_src = REPLAY_RS_MAIN.replace("%ENTRY%", &short_name);
    let main_rs = rs_dir.join("main.rs");
    fs::write(&main_rs, main_src)?;

    let bin = rs_dir.join("replay_rs");
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let output = Command::new(&rustc)
        .args([
            "--edition=2024",
            "-Awarnings",
            "-Copt-level=2",
            "-Cdebug-assertions=on",
            "-Coverflow-checks=on",
            "-Cpanic=abort",
        ])
        .arg(&main_rs)
        .arg("-o")
        .arg(&bin)
        .output()
        .with_context(|| {
            format!(
                "failed to start `{}` for --with-rs replay",
                rustc.to_string_lossy()
            )
        })?;
    if !output.status.success() {
        bail!(
            "rustc failed compiling --with-rs replay binary:\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let status_file = run_dir.join("rs_replay_status.bin");
    let _ = fs::remove_file(&status_file);

    let args = vec![
        manifest_file.as_os_str().to_os_string(),
        timeout_secs.to_string().into(),
        rss_limit_mb.to_string().into(),
        max_len.to_string().into(),
        status_file.as_os_str().to_os_string(),
    ];
    let ran: BoundedRun = run_bounded(&bin, &args, run_dir, wall_limit, cpu_limit_secs)?;
    let status = read_replay_status(&status_file);
    let expected = seeds.len() as u64;
    let passed = ran.success && status == ReplayStatus::Done(expected);
    let (failing_seed, target_crashed) = if passed {
        (None, false)
    } else {
        match status {
            ReplayStatus::Running(idx) => (
                usize::try_from(idx)
                    .ok()
                    .and_then(|i| seeds.get(i).cloned()),
                true,
            ),
            ReplayStatus::Rejected(idx) => (
                usize::try_from(idx)
                    .ok()
                    .and_then(|i| seeds.get(i).cloned()),
                false,
            ),
            ReplayStatus::NotStarted | ReplayStatus::Done(_) => (None, false),
        }
    };
    let seeds_executed = match status {
        ReplayStatus::Done(n) => n.min(expected),
        ReplayStatus::Running(idx) => idx.saturating_add(1).min(expected),
        ReplayStatus::Rejected(idx) => idx.min(expected),
        ReplayStatus::NotStarted => 0,
    };
    Ok(RsReplayOutcome {
        passed,
        exit_code: ran.exit_code,
        seeds_executed,
        failing_seed,
        target_crashed,
        stderr: ran.stderr,
    })
}
