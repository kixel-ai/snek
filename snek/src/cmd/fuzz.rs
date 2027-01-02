//! The `snek fuzz` command: coverage-guided libFuzzer execution, corpus merge/minimization,
//! and deterministic corpus replay (with optional `mir2rs` parity).
//!
//! Strictly **tested only**: `snek fuzz` proves nothing. Lowered Rattle MIR is checked with
//! `NativeOptions::is_checked` + LLVM AddressSanitizer (+ LLVM `SanitizerCoverage` for fuzzing),
//! while C runtime/shims are compiled with clang ASan + UBSan (`-fsanitize-trap=undefined`).

#[cfg(feature = "rs")]
mod replay_rs;
#[cfg(test)]
mod test;

use crate::repo::Repo;
use crate::tools_bundle::ToolsBundle;
use crate::{Host, Selection};
use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::Args;
use mir2llvm::fuzz::{
    self, C_RUNTIME_INSTRUMENTATION, COVERAGE_INSTRUMENTATION, Mode as FuzzMode,
    RATTLE_MIR_INSTRUMENTATION,
};
use mir2llvm::{NativeTarget, Request, Target};
use rattle_ir::pkg;
use rattle_ir::syntax::Program;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use snek::manifest::{Manifest, module_name};
use snek::plan::{Kind, Mode as PlanMode, Plan};
use snek::session::Policy;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::io::{Read, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Build timeout for LLVM compilation and linking.
const BUILD_LIMIT: Duration = Duration::from_secs(600);
/// Default total time bound in seconds when neither `--runs` nor `--max-total-time` is set.
const DEFAULT_MAX_TOTAL_TIME_SECS: u64 = 60;
/// Default max seed size in bytes during deterministic replay when `--max-len` is omitted (64 MiB).
const DEFAULT_REPLAY_MAX_LEN: u64 = 64 * 1024 * 1024;
/// Default run budget for `--minimize` when `--runs` is omitted.
const DEFAULT_MINIMIZE_RUNS: u64 = 10_000;
/// Maximum captured stdout/stderr bytes per child process so noisy targets cannot exhaust host RAM.
const MAX_CAPTURE_BYTES: usize = 1024 * 1024;

#[derive(Args, Debug, Clone)]
pub struct Fuzz {
    /// Crate name or folder path
    #[arg(value_name = "CRATE")]
    pub krate: String,
    /// Fuzz target function path (signature `fn(&[u8])`), e.g. `fuzz_parse` or `crate_name::fuzz_parse`
    #[arg(value_name = "TARGET")]
    pub target: String,
    /// Target platform (defaults to host; unsupported or cross targets fail closed)
    #[arg(long = "target", value_name = "PLATFORM")]
    pub platform: Option<String>,
    /// Load MIR from committed/cached `mir/rpkg.sha256` instead of compiling live Rattle sources
    #[arg(long)]
    pub from_mir: bool,
    /// Allow stale committed MIR when using `--from-mir`
    #[arg(long, requires = "from_mir")]
    pub allow_stale_mir: bool,
    /// LLVM optimization level for lowered MIR (0..=3)
    #[arg(
        long,
        value_name = "LEVEL",
        default_value_t = 1,
        value_parser = clap::value_parser!(u32).range(0..=3)
    )]
    pub level: u32,
    /// Deterministically replay every seed file in PATH (directory or single file) in sorted order
    #[arg(long, value_name = "PATH", group = "mode")]
    pub replay: Option<PathBuf>,
    /// Minimize a crashing input artifact (`-minimize_crash=1`)
    #[arg(long, value_name = "CRASH_FILE", group = "mode")]
    pub minimize: Option<PathBuf>,
    /// Merge and deduplicate `--corpus` directories into OUT_DIR (`-merge=1`)
    #[arg(long, value_name = "OUT_DIR", group = "mode")]
    pub merge: Option<PathBuf>,
    /// Also replay the same sorted corpus seeds through `mir2rs` for `crates.io` parity
    #[arg(long, requires = "replay")]
    pub with_rs: bool,
    /// Corpus directory (repeatable; first directory receives newly discovered inputs in fuzz mode)
    #[arg(long, value_name = "DIR")]
    pub corpus: Vec<PathBuf>,
    /// Directory for crash, timeout, and OOM artifacts
    #[arg(long, value_name = "DIR")]
    pub artifacts: Option<PathBuf>,
    /// Bound fuzz execution to at most N runs (`-runs=N`)
    #[arg(long, value_name = "N")]
    pub runs: Option<u64>,
    /// Deterministic PRNG seed for libFuzzer (`-seed=SEED`)
    #[arg(long, value_name = "SEED")]
    pub seed: Option<u32>,
    /// Bound total execution time in seconds (`-max_total_time=SECS`)
    #[arg(long, value_name = "SECS")]
    pub max_total_time: Option<u64>,
    /// Per-input timeout in seconds (`-timeout=SECS` and replay per-seed timeout)
    #[arg(long, value_name = "SECS", default_value_t = 10)]
    pub timeout: u64,
    /// Memory RSS limit in MiB (`-rss_limit_mb=MB` and replay RSS watchdog)
    #[arg(long, value_name = "MB", default_value_t = 2048)]
    pub rss_limit_mb: u64,
    /// Maximum input length in bytes (`-max_len=BYTES` and replay max seed size)
    #[arg(long, value_name = "BYTES")]
    pub max_len: Option<u64>,
    /// Print machine-readable JSON summary
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum RunMode {
    Fuzz,
    Replay,
    Merge,
    Minimize,
}

impl RunMode {
    fn from_cli(cli: &Fuzz) -> Self {
        if cli.replay.is_some() {
            Self::Replay
        } else if cli.merge.is_some() {
            Self::Merge
        } else if cli.minimize.is_some() {
            Self::Minimize
        } else {
            Self::Fuzz
        }
    }

    fn build_mode(self) -> FuzzMode {
        match self {
            Self::Replay => FuzzMode::Replay,
            Self::Fuzz | Self::Merge | Self::Minimize => FuzzMode::LibFuzzer,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Fuzz => "fuzz",
            Self::Replay => "replay",
            Self::Merge => "merge",
            Self::Minimize => "minimize",
        }
    }
}

#[derive(Debug, Serialize)]
struct InstrumentationReport {
    rattle_mir: &'static str,
    c_runtime: &'static str,
    coverage: Option<&'static str>,
}

#[derive(Debug, Serialize)]
struct LimitsReport {
    runs: Option<u64>,
    seed: Option<u32>,
    max_total_time_secs: Option<u64>,
    timeout_secs: u64,
    rss_limit_mb: u64,
    max_len: Option<u64>,
}

#[derive(Debug, Serialize)]
struct WithRsReport {
    enabled: bool,
    status: &'static str,
    seeds_executed: u64,
    exit_code: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    failing_seed: Option<String>,
}

#[derive(Debug, Serialize)]
struct Summary {
    schema_version: u32,
    verification_tier: &'static str,
    #[serde(rename = "crate")]
    krate: String,
    target: String,
    platform: &'static str,
    mode: RunMode,
    instrumentation: InstrumentationReport,
    limits: LimitsReport,
    status: &'static str,
    exit_code: i32,
    seeds_executed: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    corpus_dir: Option<String>,
    artifacts: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    failing_seed: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    diagnostic: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    with_rs: Option<WithRsReport>,
}

pub(super) struct BoundedRun {
    pub(super) success: bool,
    pub(super) exit_code: i32,
    pub(super) stderr: String,
}

/// Validates target platform and resource limits before compiling or executing anything.
fn validate_cli(cli: &Fuzz) -> Result<(NativeTarget, RunMode)> {
    let target = match &cli.platform {
        Some(name) => {
            Target::named(name).map_err(|it| anyhow!("unsupported target `{name}`: {it}"))?
        }
        None => NativeTarget::host()
            .map(Target::Native)
            .context("this host has no supported mir2llvm fuzz target")?,
    };
    let native = fuzz::check_target(target).map_err(anyhow::Error::msg)?;
    let mode = RunMode::from_cli(cli);

    ensure!(cli.timeout >= 1, "--timeout must be at least 1 second");
    ensure!(
        cli.rss_limit_mb >= 1,
        "--rss-limit-mb must be at least 1 MiB (0 would disable memory bounds)"
    );
    ensure!(
        cli.runs != Some(0),
        "--runs must be at least 1 when specified"
    );
    ensure!(
        cli.max_total_time != Some(0),
        "--max-total-time must be at least 1 second when specified"
    );
    ensure!(
        cli.max_len != Some(0),
        "--max-len must be at least 1 byte when specified"
    );
    if cli.with_rs {
        #[cfg(not(feature = "rs"))]
        bail!("--with-rs requires `snek` built with the `rs` feature");
    }
    if mode == RunMode::Merge {
        ensure!(
            !cli.corpus.is_empty(),
            "--merge requires at least one input --corpus DIR"
        );
        for dir in &cli.corpus {
            ensure!(
                dir.is_dir(),
                "input corpus directory `{}` does not exist",
                dir.display()
            );
        }
    }
    if let Some(crash) = &cli.minimize {
        let meta = fs::symlink_metadata(crash)
            .with_context(|| format!("cannot read crash artifact `{}`", crash.display()))?;
        ensure!(
            meta.file_type().is_file(),
            "crash artifact `{}` must be a regular file (not a directory or symlink)",
            crash.display()
        );
    }
    if mode == RunMode::Replay && !cli.corpus.is_empty() {
        bail!("--corpus cannot be combined with --replay PATH");
    }
    Ok((native, mode))
}

/// Normalizes `<TARGET>` against the crate's Rattle module name.
fn normalize_entry(module: &str, raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "fuzz target name cannot be empty");
    let prefix = format!("{module}::");
    if trimmed.starts_with(&prefix) {
        Ok(trimmed.to_owned())
    } else {
        Ok(format!("{prefix}{trimmed}"))
    }
}

fn slug(entry: &str) -> String {
    entry
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

/// Collects regular seed files from a file or directory in deterministic sorted order, refusing
/// symlinks and empty directories.
fn collect_seeds(path: &Path) -> Result<Vec<PathBuf>> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("cannot access replay path `{}`", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!("refusing symlink replay path `{}`", path.display());
    }
    if meta.file_type().is_file() {
        let canonical = fs::canonicalize(path)
            .with_context(|| format!("cannot resolve `{}`", path.display()))?;
        return Ok(vec![canonical]);
    }
    ensure!(
        meta.file_type().is_dir(),
        "replay path `{}` must be a regular file or directory",
        path.display()
    );
    let root =
        fs::canonicalize(path).with_context(|| format!("cannot resolve `{}`", path.display()))?;
    let mut seeds = Vec::new();
    walk_seeds(&root, &root, &mut seeds)?;
    seeds.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    ensure!(
        !seeds.is_empty(),
        "replay directory `{}` contains no seed files",
        path.display()
    );
    Ok(seeds.into_iter().map(|(_, full)| full).collect())
}

fn walk_seeds(root: &Path, current: &Path, out: &mut Vec<(String, PathBuf)>) -> Result<()> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(current)
        .with_context(|| format!("cannot read directory `{}`", current.display()))?
    {
        let entry = entry?;
        entries.push(entry);
    }
    entries.sort_by(|a, b| {
        a.file_name()
            .as_encoded_bytes()
            .cmp(b.file_name().as_encoded_bytes())
    });
    for entry in entries {
        let file_type = entry.file_type()?;
        let path = entry.path();
        if file_type.is_symlink() {
            bail!(
                "refusing symlink `{}` inside replay corpus directory",
                path.display()
            );
        }
        if file_type.is_dir() {
            walk_seeds(root, &path, out)?;
        } else if file_type.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned();
            out.push((rel, path));
        } else {
            bail!(
                "refusing non-regular entry `{}` inside replay corpus directory",
                path.display()
            );
        }
    }
    Ok(())
}

/// Loads the crate's MIR either from committed/cached `mir/rpkg.sha256` (`--from-mir`) or by
/// compiling the current Rattle sources via `Host` and `Mode::EntryMir`, returning the resolved
/// manifest (including external `model-only` metadata) alongside the MIR.
fn load_program(
    repo: &Repo,
    manifest: Manifest,
    folder: &str,
    entry: &str,
    cli: &Fuzz,
) -> Result<(Program, Option<rattle_ir::interface::Interface>, Manifest)> {
    if cli.from_mir {
        if !cli.allow_stale_mir {
            crate::ensure_named_fresh(repo, &manifest, std::slice::from_ref(&cli.krate))?;
        }
        let resolved = if manifest.has(folder) {
            let (resolved, _) = crate::external::resolve_cached(
                manifest,
                &crate::caches()?.join("snek"),
                &[folder.to_owned()],
            )?;
            resolved
        } else {
            manifest
        };
        let crate_dir = repo.folder(folder);
        let package = rattle_ir::proof::package(&crate_dir)
            .map_err(|it| anyhow!("cannot load committed MIR for `{folder}`: {it}"))?;
        return Ok((package.program, Some(package.interface), resolved));
    }
    // Fuzzing is strictly tested-only and compiles unproved MIR via `Mode::EntryMir`.
    // Keep it off the certificate runner and isolated from proof receipts.
    let selection = Selection {
        unsafe_rust_runner: true,
        runner: None,
    };
    let host = Host::with(Repo::find()?, Policy::Reuse, &selection, false, false)?;
    let mut known = BTreeMap::new();
    let mut crates = host.read(&host.chain(folder)?, &mut known)?;
    // A Rattle library leaves the global allocator unbound (`alloc::alloc::give_back`);
    // synthesize an in-memory `src/main.rt` when absent so heap allocations (`Vec`, `Box`,
    // `String`) lower through `mir2llvm`'s allocator hooks without touching disk.
    if let Some(last) = crates.last_mut()
        && !last.files.contains_key("src/main.rt")
        && let Some(&lib_digest) = last.files.get("src/lib.rt")
    {
        let mut source = fs::read_to_string(host.store.file(lib_digest)?)?;
        source.push_str("\nfn main() {}\n");
        let main_digest = host.store.add_bytes(source.as_bytes())?;
        last.files.insert("src/main.rt".to_owned(), main_digest);
    }
    let names: BTreeMap<String, String> = crates
        .iter()
        .map(|it| (it.name().to_owned(), it.folder.clone()))
        .collect();
    let mut plan = Plan::new().for_hosted(host.hosted_by_default());
    plan.add(
        &crates,
        &PlanMode::EntryMir {
            path: entry.to_owned(),
        },
        &host.logic,
        &host.tools,
        None,
    )?;
    let made = crate::measure_core::go(&host, &plan, Policy::Reuse, host.budget(), &names, false)?;
    let step_id = plan
        .steps()
        .find(|(_, step)| step.kind == Kind::Entry && step.crate_name == module_name(folder))
        .map(|(id, _)| id)
        .context("MIR entry compilation step did not run")?;
    let digest = made
        .get(&step_id)
        .and_then(|outputs| outputs.values().next().copied())
        .context("MIR entry step produced no output")?;
    let bytes = fs::read(host.store.file(digest)?)?;
    let program = pkg::program(&bytes).map_err(|it| anyhow!("invalid MIR for `{entry}`: {it}"))?;
    Ok((program, None, host.manifest))
}

/// Collects all declared `[rs.stand-ins]` crate names across `folder` and its dependency chain so
/// reachable Rust stand-ins fail closed instead of silently fuzzing proof models.
fn collect_stand_ins(manifest: &Manifest, folder: &str) -> Vec<String> {
    let folders = manifest
        .chain(folder)
        .unwrap_or_else(|| vec![folder.to_owned()]);
    let mut stand_ins = BTreeSet::new();
    for dep in &folders {
        if let Some(rs) = manifest.rs(dep) {
            stand_ins.extend(rs.stand_ins.keys().cloned());
        }
    }
    stand_ins.into_iter().collect()
}

/// Reads a child stream while bounding memory to the trailing `MAX_CAPTURE_BYTES` bytes so noisy
/// targets cannot exhaust host RAM while final crash diagnostics and libFuzzer totals survive.
fn read_capped(pipe: Option<impl Read>) -> String {
    let mut buf: VecDeque<u8> = VecDeque::new();
    if let Some(mut pipe) = pipe {
        let mut chunk = [0_u8; 8192];
        while let Ok(n) = pipe.read(&mut chunk) {
            if n == 0 {
                break;
            }
            if let Some(slice) = chunk.get(..n) {
                if slice.len() >= MAX_CAPTURE_BYTES {
                    buf.clear();
                    let start = slice.len().saturating_sub(MAX_CAPTURE_BYTES);
                    if let Some(tail) = slice.get(start..) {
                        buf.extend(tail);
                    }
                } else {
                    let overflow = buf
                        .len()
                        .saturating_add(slice.len())
                        .saturating_sub(MAX_CAPTURE_BYTES);
                    if overflow > 0 {
                        buf.drain(..overflow);
                    }
                    buf.extend(slice);
                }
            }
        }
    }
    String::from_utf8_lossy(buf.make_contiguous()).into_owned()
}

/// Runs a fuzzed or replay binary in its own process group with a cleared minimal environment,
/// dedicated working directory, `RLIMIT_CORE = 0`, `RLIMIT_CPU`, and a parent wall-clock watchdog.
pub(super) fn run_bounded(
    binary: &Path,
    args: &[OsString],
    run_dir: &Path,
    wall_limit: Duration,
    cpu_limit_secs: u64,
) -> Result<BoundedRun> {
    fs::create_dir_all(run_dir)?;
    let mut cmd = Command::new(binary);
    cmd.args(args)
        .current_dir(run_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        cmd.env("PATH", path);
    }
    // Keep ASan/UBSan crash reporting crisp and deterministic without leaking caller secrets.
    cmd.env("ASAN_OPTIONS", "abort_on_error=1:symbolize=1");
    cmd.env("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1");

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let cpu_limit = cpu_limit_secs.max(1);
        // SAFETY: `setrlimit` is async-signal-safe and called immediately before `exec`.
        // `sandbox::process::spawn` chains its own `process_group(0)`, `PR_SET_PDEATHSIG`,
        // `RLIMIT_CORE = 0`, and SIGINT/SIGTERM signal-group registration.
        unsafe {
            cmd.pre_exec(move || {
                let cpu = libc::rlimit {
                    rlim_cur: cpu_limit as libc::rlim_t,
                    rlim_max: cpu_limit as libc::rlim_t,
                };
                let _ = libc::setrlimit(libc::RLIMIT_CPU, &cpu);
                Ok(())
            });
        }
    }

    let (mut child, mut group) = crate::sandbox::process::spawn(&mut cmd)
        .with_context(|| format!("failed to launch `{}`", binary.display()))?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (tx, rx) = mpsc::channel();
    let err_thread = std::thread::spawn(move || read_capped(stderr_pipe));
    std::thread::spawn(move || {
        let _stdout = read_capped(stdout_pipe);
        let stderr = err_thread.join().unwrap_or_default();
        let _ = tx.send(stderr);
    });

    let (mut stderr, timed_out) = match rx.recv_timeout(wall_limit) {
        Ok(err) => (err, false),
        Err(_) => {
            group.kill();
            let _ = child.kill();
            let _ = child.wait();
            group.reaped();
            let err = rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
            (err, true)
        }
    };
    if timed_out {
        if !stderr.is_empty() && !stderr.ends_with('\n') {
            stderr.push('\n');
        }
        stderr.push_str("ERROR: snek fuzz wall-clock watchdog limit exceeded\n");
    }
    let status = child
        .wait()
        .with_context(|| format!("failed waiting on `{}`", binary.display()))?;
    group.reaped();
    let exit_code = if timed_out {
        124
    } else {
        status.code().unwrap_or(1)
    };
    Ok(BoundedRun {
        success: !timed_out && status.success(),
        exit_code,
        stderr,
    })
}

/// Out-of-band replay progress written by `fuzz_replay.c` and `replay_rs.rs` to a private status
/// file so target stdout output can never interfere with completion reporting or seed attribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReplayStatus {
    NotStarted,
    /// Seed was rejected during input validation/reading (e.g. oversized) before reaching target.
    Rejected(u64),
    /// Seed reached the fuzz target and was executing when the process ended.
    Running(u64),
    /// All seeds finished cleanly.
    Done(u64),
}

pub(super) fn read_replay_status(status_file: &Path) -> ReplayStatus {
    let Ok(bytes) = fs::read(status_file) else {
        return ReplayStatus::NotStarted;
    };
    let (Some(head), Some(tail)) = (bytes.get(..8), bytes.get(8..16)) else {
        return ReplayStatus::NotStarted;
    };
    let (Ok(state_arr), Ok(val_arr)) = (<[u8; 8]>::try_from(head), <[u8; 8]>::try_from(tail))
    else {
        return ReplayStatus::NotStarted;
    };
    let state = u64::from_le_bytes(state_arr);
    let value = u64::from_le_bytes(val_arr);
    match state {
        1 => ReplayStatus::Running(value),
        2 => ReplayStatus::Done(value),
        3 => ReplayStatus::Rejected(value),
        _ => ReplayStatus::NotStarted,
    }
}

fn short_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(16);
    for byte in digest.iter().take(8) {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn ensure_artifacts_dir(artifacts_dir: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(artifacts_dir) {
        ensure!(
            meta.file_type().is_dir(),
            "artifacts destination `{}` exists and is not a directory",
            artifacts_dir.display()
        );
    }
    fs::create_dir_all(artifacts_dir).with_context(|| {
        format!(
            "cannot prepare artifacts directory `{}`",
            artifacts_dir.display()
        )
    })?;
    Ok(())
}

fn publish_artifact_bytes(artifacts_dir: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf> {
    ensure_artifacts_dir(artifacts_dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(artifacts_dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    let dest = artifacts_dir.join(name);
    tmp.persist(&dest).map_err(|err| {
        anyhow!(
            "cannot publish artifact `{}`: {}",
            dest.display(),
            err.error
        )
    })?;
    Ok(dest)
}

fn publish_seed_artifact(
    artifacts_dir: &Path,
    prefix: &str,
    seed_path: &Path,
    max_len: u64,
) -> Result<PathBuf> {
    let meta = fs::symlink_metadata(seed_path)
        .with_context(|| format!("cannot stat failing seed `{}`", seed_path.display()))?;
    ensure!(
        meta.file_type().is_file(),
        "failing seed `{}` is not a regular file",
        seed_path.display()
    );
    ensure!(
        meta.len() <= max_len,
        "failing seed `{}` exceeds max input length ({} > {max_len} bytes)",
        seed_path.display(),
        meta.len()
    );
    let file = fs::File::open(seed_path)
        .with_context(|| format!("cannot open failing seed `{}`", seed_path.display()))?;
    let mut bytes = Vec::new();
    file.take(max_len.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("cannot read failing seed `{}`", seed_path.display()))?;
    ensure!(
        (bytes.len() as u64) <= max_len,
        "failing seed `{}` exceeds max input length ({} > {max_len} bytes)",
        seed_path.display(),
        bytes.len()
    );
    let name = format!("{prefix}-{}", short_sha256(&bytes));
    publish_artifact_bytes(artifacts_dir, &name, &bytes)
}

fn parse_libfuzzer_runs(stderr: &str) -> u64 {
    let mut best = 0_u64;
    for line in stderr.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Done ")
            && let Some(num) = rest.split_whitespace().next()
            && let Ok(parsed) = num.parse::<u64>()
        {
            best = best.max(parsed);
        } else if let Some(rest) = trimmed.strip_prefix('#')
            && let Some(num) = rest.split_whitespace().next()
            && let Ok(parsed) = num.parse::<u64>()
        {
            best = best.max(parsed);
        }
    }
    best
}

fn list_artifact_files(dir: &Path) -> BTreeSet<PathBuf> {
    let mut set = BTreeSet::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return set;
    };
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|t| t.is_file()) {
            set.insert(entry.path());
        }
    }
    set
}

fn resolve_abs(path: &Path) -> Result<PathBuf> {
    std::path::absolute(path).with_context(|| format!("cannot resolve `{}`", path.display()))
}

fn write_manifest(path: &Path, seeds: &[PathBuf]) -> Result<()> {
    let mut data = Vec::new();
    for seed in seeds {
        let text = seed
            .to_str()
            .with_context(|| format!("non-UTF-8 seed path `{}`", seed.display()))?;
        ensure!(
            !text.contains('\0'),
            "seed path `{text}` contains a NUL byte"
        );
        data.extend_from_slice(text.as_bytes());
        data.push(0);
    }
    fs::write(path, data)?;
    Ok(())
}

fn diagnostic_tail(stderr: &str) -> Option<String> {
    const MAX_DIAGNOSTIC_BYTES: usize = 8192;
    let trimmed = stderr.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= MAX_DIAGNOSTIC_BYTES {
        return Some(trimmed.to_owned());
    }
    let start = trimmed.len().saturating_sub(MAX_DIAGNOSTIC_BYTES);
    let safe = (start..trimmed.len())
        .find(|&idx| trimmed.is_char_boundary(idx))
        .unwrap_or(trimmed.len());
    trimmed.get(safe..).map(ToOwned::to_owned)
}

fn print_summary(summary: &Summary, stderr: &str, json: bool) -> Result<()> {
    if json {
        println!("{}", serde_json::to_string_pretty(summary)?);
        if summary.status != "passed" && !stderr.trim().is_empty() {
            eprintln!("{}", stderr.trim_end());
        }
        return Ok(());
    }
    println!(
        "snek fuzz {} {} ({}, tested only; proves nothing)",
        summary.krate,
        summary.target,
        summary.mode.label()
    );
    println!("  target: {}", summary.platform);
    println!("  Rattle MIR: {}", summary.instrumentation.rattle_mir);
    if let Some(cov) = summary.instrumentation.coverage {
        println!("  coverage: {cov}");
    }
    println!("  C runtime/shims: {}", summary.instrumentation.c_runtime);
    println!(
        "  status: {} (exit {}, {} runs/seeds)",
        summary.status, summary.exit_code, summary.seeds_executed
    );
    if let Some(seed) = &summary.failing_seed {
        println!("  failing seed: {seed}");
    }
    for artifact in &summary.artifacts {
        println!("  artifact: {artifact}");
    }
    if let Some(rs) = &summary.with_rs {
        println!(
            "  mir2rs replay parity: {} (exit {}, {} seeds)",
            rs.status, rs.exit_code, rs.seeds_executed
        );
        if let Some(seed) = &rs.failing_seed {
            println!("  mir2rs failing seed: {seed}");
        }
    }
    if summary.status != "passed" && !stderr.trim().is_empty() {
        eprintln!("{}", stderr.trim_end());
    }
    Ok(())
}

pub fn run(cli: Fuzz) -> Result<ExitCode> {
    let (native_target, mode) = validate_cli(&cli)?;
    let repo = Repo::find()?;
    let manifest = repo.manifest()?;
    let folder = crate::affected::named(&repo, &manifest, &cli.krate)?;
    let module = module_name(&folder);
    let entry = normalize_entry(&module, &cli.target)?;

    let build_mode = mode.build_mode();
    let tools = ToolsBundle::of(Some(manifest.root()), crate::cache()?);
    tools.ready(&fuzz::needs(build_mode))?;
    fuzz::check_runtimes(native_target, build_mode).map_err(anyhow::Error::msg)?;

    // Collect seeds before building so invalid replay paths/empty dirs fail fast.
    let replay_seeds = match &cli.replay {
        Some(path) => Some(collect_seeds(path)?),
        None => None,
    };

    let (program, interface, resolved_manifest) =
        load_program(&repo, manifest, &folder, &entry, &cli)?;
    let options = fuzz::options(native_target, build_mode);
    let model_only = resolved_manifest.model_only();
    let stand_ins = collect_stand_ins(&resolved_manifest, &folder);
    let request = Request {
        interface: interface.as_ref(),
        stand_ins: &stand_ins,
        model_only: &model_only,
        ..Request::default()
    };
    let llvm_module = fuzz::translate(&program, &entry, &request, &options)
        .map_err(|it| anyhow!("cannot lower fuzz target `{entry}`: {it}"))?;

    let base_dir = repo.root.join(".tmp/fuzz").join(&module).join(slug(&entry));
    fs::create_dir_all(&base_dir)?;
    // Keep build outputs, replay manifests, status files, and staged artifacts private to this
    // invocation so concurrent runs against the same target never collide.
    let session_dir = tempfile::Builder::new()
        .prefix(&format!("session-{}-", mode.label()))
        .tempdir_in(&base_dir)?;
    let work_dir = session_dir.path().join("work");
    let run_dir = session_dir.path().join("run");
    let stage_artifacts_dir = session_dir.path().join("artifacts");
    fs::create_dir_all(&work_dir)?;
    fs::create_dir_all(&run_dir)?;
    fs::create_dir_all(&stage_artifacts_dir)?;
    let binary = work_dir.join(format!("target-{}", mode.label()));
    fuzz::build(
        &llvm_module,
        &options,
        build_mode,
        cli.level,
        &[],
        &work_dir,
        &binary,
        BUILD_LIMIT,
    )
    .map_err(|it| anyhow!("cannot build fuzz target `{entry}`: {it}"))?;

    let effective_max_total_time = match (mode, cli.runs, cli.max_total_time) {
        (RunMode::Fuzz, None, None) => Some(DEFAULT_MAX_TOTAL_TIME_SECS),
        (RunMode::Minimize, _, None) => Some(DEFAULT_MAX_TOTAL_TIME_SECS),
        (_, _, explicit) => explicit,
    };
    let effective_runs = match (mode, cli.runs) {
        (RunMode::Minimize, None) => Some(DEFAULT_MINIMIZE_RUNS),
        (_, explicit) => explicit,
    };

    let artifacts_dir = match &cli.artifacts {
        Some(dir) => resolve_abs(dir)?,
        None => resolve_abs(&base_dir.join("artifacts"))?,
    };
    // Validate and create the persistent artifacts destination before running so an invalid
    // path (such as an existing regular file) fails fast rather than losing a discovered crash.
    ensure_artifacts_dir(&artifacts_dir)?;

    let (summary, stderr) = match mode {
        RunMode::Replay => {
            let seeds = replay_seeds.as_deref().unwrap_or(&[]);
            let manifest_file = run_dir.join("replay_manifest.nul");
            let status_file = run_dir.join("replay_status.bin");
            write_manifest(&manifest_file, seeds)?;
            let _ = fs::remove_file(&status_file);
            let max_len = cli.max_len.unwrap_or(DEFAULT_REPLAY_MAX_LEN);
            #[cfg_attr(not(feature = "rs"), allow(unused_variables))]
            let replay_start = Instant::now();
            let per_backend_default = Duration::from_secs(
                (seeds.len() as u64)
                    .max(1)
                    .saturating_mul(cli.timeout)
                    .saturating_add(30),
            );
            let native_wall = cli
                .max_total_time
                .map(Duration::from_secs)
                .unwrap_or(per_backend_default);
            let native_cpu = if cli.max_total_time.is_some() {
                native_wall.as_secs().max(1)
            } else {
                native_wall.as_secs().saturating_add(30)
            };
            let args = vec![
                manifest_file.as_os_str().to_os_string(),
                cli.timeout.to_string().into(),
                cli.rss_limit_mb.to_string().into(),
                max_len.to_string().into(),
                status_file.as_os_str().to_os_string(),
            ];
            let ran = run_bounded(&binary, &args, &run_dir, native_wall, native_cpu)?;
            let replay_status = read_replay_status(&status_file);
            let expected = seeds.len() as u64;
            let native_passed = ran.success && replay_status == ReplayStatus::Done(expected);
            let (native_failing_path, native_target_crashed) = if native_passed {
                (None, false)
            } else {
                match replay_status {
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
            let native_executed = match replay_status {
                ReplayStatus::Done(n) => n.min(expected),
                ReplayStatus::Running(idx) => idx.saturating_add(1).min(expected),
                ReplayStatus::Rejected(idx) => idx.min(expected),
                ReplayStatus::NotStarted => 0,
            };

            let mut saved_artifacts = Vec::new();
            if !native_passed
                && native_target_crashed
                && let Some(seed_path) = &native_failing_path
            {
                let saved =
                    publish_seed_artifact(&artifacts_dir, "replay-crash", seed_path, max_len)?;
                saved_artifacts.push(saved.display().to_string());
            }

            #[cfg_attr(not(feature = "rs"), allow(unused_mut))]
            let mut combined_stderr = ran.stderr;
            let with_rs: Option<WithRsReport> = if cli.with_rs {
                #[cfg(feature = "rs")]
                {
                    // Explicit `--max-total-time` is a single shared budget across both backends;
                    // the derived default budgets each backend pass independently.
                    let rs_wall = match cli.max_total_time {
                        Some(secs) => {
                            Duration::from_secs(secs).saturating_sub(replay_start.elapsed())
                        }
                        None => per_backend_default,
                    };
                    let rs_out = if rs_wall.is_zero() {
                        replay_rs::RsReplayOutcome {
                            passed: false,
                            exit_code: 124,
                            seeds_executed: 0,
                            failing_seed: None,
                            target_crashed: false,
                            stderr:
                                "ERROR: snek fuzz --max-total-time budget exhausted before --with-rs replay\n"
                                    .into(),
                        }
                    } else {
                        let rs_cpu = if cli.max_total_time.is_some() {
                            rs_wall.as_secs().max(1)
                        } else {
                            rs_wall.as_secs().saturating_add(30)
                        };
                        replay_rs::run_rs_replay(
                            &program,
                            &entry,
                            &work_dir,
                            &run_dir,
                            &manifest_file,
                            seeds,
                            cli.timeout,
                            cli.rss_limit_mb,
                            max_len,
                            rs_wall,
                            rs_cpu,
                        )?
                    };
                    if !rs_out.passed {
                        if !rs_out.stderr.trim().is_empty() {
                            if !combined_stderr.is_empty() {
                                combined_stderr.push('\n');
                            }
                            combined_stderr.push_str("--- mir2rs replay stderr ---\n");
                            combined_stderr.push_str(&rs_out.stderr);
                        }
                        if rs_out.target_crashed
                            && let Some(seed_path) = &rs_out.failing_seed
                            && native_failing_path.as_ref() != Some(seed_path)
                        {
                            let saved = publish_seed_artifact(
                                &artifacts_dir,
                                "replay-rs-crash",
                                seed_path,
                                max_len,
                            )?;
                            saved_artifacts.push(saved.display().to_string());
                        }
                    }
                    Some(WithRsReport {
                        enabled: true,
                        status: if rs_out.passed { "passed" } else { "failed" },
                        seeds_executed: rs_out.seeds_executed,
                        exit_code: rs_out.exit_code,
                        failing_seed: rs_out.failing_seed.map(|p| p.display().to_string()),
                    })
                }
                #[cfg(not(feature = "rs"))]
                {
                    None
                }
            } else {
                None
            };
            saved_artifacts.sort();
            saved_artifacts.dedup();

            let rs_passed = with_rs.as_ref().is_none_or(|r| r.status == "passed");
            let overall_passed = native_passed && rs_passed;
            let overall_exit = if overall_passed {
                0
            } else if !native_passed {
                ran.exit_code
            } else {
                with_rs.as_ref().map_or(1, |r| r.exit_code)
            };

            let summary = Summary {
                schema_version: 1,
                verification_tier: "tested",
                krate: module.clone(),
                target: entry.clone(),
                platform: native_target.name(),
                mode,
                instrumentation: InstrumentationReport {
                    rattle_mir: RATTLE_MIR_INSTRUMENTATION,
                    c_runtime: C_RUNTIME_INSTRUMENTATION,
                    coverage: None,
                },
                limits: LimitsReport {
                    runs: None,
                    seed: None,
                    max_total_time_secs: effective_max_total_time,
                    timeout_secs: cli.timeout,
                    rss_limit_mb: cli.rss_limit_mb,
                    max_len: Some(max_len),
                },
                status: if overall_passed { "passed" } else { "failed" },
                exit_code: overall_exit,
                seeds_executed: native_executed,
                corpus_dir: cli.replay.as_ref().map(|p| p.display().to_string()),
                artifacts: saved_artifacts,
                failing_seed: native_failing_path.map(|p| p.display().to_string()),
                diagnostic: (!overall_passed)
                    .then(|| diagnostic_tail(&combined_stderr))
                    .flatten(),
                with_rs,
            };
            (summary, combined_stderr)
        }
        RunMode::Fuzz | RunMode::Merge | RunMode::Minimize => {
            let wall_secs = effective_max_total_time
                .map(|t| t.saturating_add(30))
                .unwrap_or_else(|| cli.timeout.saturating_mul(30).max(300));
            let wall_limit = Duration::from_secs(wall_secs);
            let cpu_limit_secs = wall_secs.saturating_add(60);

            let mut args: Vec<OsString> = vec![
                format!("-rss_limit_mb={}", cli.rss_limit_mb).into(),
                format!("-timeout={}", cli.timeout).into(),
                format!("-artifact_prefix={}/", stage_artifacts_dir.display()).into(),
            ];
            if let Some(runs) = effective_runs {
                args.push(format!("-runs={runs}").into());
            }
            if let Some(seed) = cli.seed {
                args.push(format!("-seed={seed}").into());
            }
            if let Some(max_time) = effective_max_total_time {
                args.push(format!("-max_total_time={max_time}").into());
            }
            if let Some(max_len) = cli.max_len {
                args.push(format!("-max_len={max_len}").into());
            }

            let mut corpus_display = None;
            let mut staged_minimized: Option<PathBuf> = None;

            match mode {
                RunMode::Fuzz => {
                    let dirs = if cli.corpus.is_empty() {
                        vec![base_dir.join("corpus")]
                    } else {
                        cli.corpus.clone()
                    };
                    for (idx, dir) in dirs.iter().enumerate() {
                        let abs = resolve_abs(dir)?;
                        fs::create_dir_all(&abs)?;
                        if idx == 0 {
                            corpus_display = Some(abs.display().to_string());
                        }
                        args.push(abs.into_os_string());
                    }
                }
                RunMode::Merge => {
                    let out_dir = resolve_abs(
                        cli.merge
                            .as_deref()
                            .context("missing --merge output directory")?,
                    )?;
                    fs::create_dir_all(&out_dir)?;
                    corpus_display = Some(out_dir.display().to_string());
                    args.push("-merge=1".into());
                    args.push(out_dir.into_os_string());
                    for dir in &cli.corpus {
                        args.push(resolve_abs(dir)?.into_os_string());
                    }
                }
                RunMode::Minimize => {
                    let crash = resolve_abs(
                        cli.minimize
                            .as_deref()
                            .context("missing --minimize crash file")?,
                    )?;
                    let min_stage = stage_artifacts_dir.join("minimized-crash");
                    args.push("-minimize_crash=1".into());
                    args.push(format!("-exact_artifact_path={}", min_stage.display()).into());
                    args.push(crash.into_os_string());
                    staged_minimized = Some(min_stage);
                }
                RunMode::Replay => {}
            }

            let ran = run_bounded(&binary, &args, &run_dir, wall_limit, cpu_limit_secs)?;
            let publish_result: Result<Vec<String>> = (|| {
                let mut published_paths = Vec::new();
                if mode == RunMode::Minimize {
                    if ran.success
                        && let Some(min_stage) = &staged_minimized
                        && min_stage.is_file()
                    {
                        let bytes = fs::read(min_stage)?;
                        let name = format!("minimized-{}", short_sha256(&bytes));
                        let published = publish_artifact_bytes(&artifacts_dir, &name, &bytes)?;
                        published_paths.push(published.display().to_string());
                    }
                } else {
                    for staged in list_artifact_files(&stage_artifacts_dir) {
                        if let Some(name) = staged.file_name().and_then(|n| n.to_str()) {
                            let bytes = fs::read(&staged)?;
                            let published = publish_artifact_bytes(&artifacts_dir, name, &bytes)?;
                            published_paths.push(published.display().to_string());
                        }
                    }
                }
                published_paths.sort();
                published_paths.dedup();
                Ok(published_paths)
            })();
            let artifacts = match publish_result {
                Ok(paths) => paths,
                Err(err) => {
                    let kept = session_dir.keep();
                    let recovery = kept.join("artifacts");
                    if !ran.stderr.trim().is_empty() {
                        eprintln!("{}", ran.stderr.trim_end());
                    }
                    bail!(
                        "{err}; staged fuzz artifacts were preserved at `{}`",
                        recovery.display()
                    );
                }
            };

            let passed = match mode {
                RunMode::Minimize => ran.success && !artifacts.is_empty(),
                _ => ran.success,
            };
            let summary = Summary {
                schema_version: 1,
                verification_tier: "tested",
                krate: module.clone(),
                target: entry.clone(),
                platform: native_target.name(),
                mode,
                instrumentation: InstrumentationReport {
                    rattle_mir: RATTLE_MIR_INSTRUMENTATION,
                    c_runtime: C_RUNTIME_INSTRUMENTATION,
                    coverage: Some(COVERAGE_INSTRUMENTATION),
                },
                limits: LimitsReport {
                    runs: effective_runs,
                    seed: cli.seed,
                    max_total_time_secs: effective_max_total_time,
                    timeout_secs: cli.timeout,
                    rss_limit_mb: cli.rss_limit_mb,
                    max_len: cli.max_len,
                },
                status: if passed { "passed" } else { "failed" },
                exit_code: ran.exit_code,
                seeds_executed: parse_libfuzzer_runs(&ran.stderr),
                corpus_dir: corpus_display,
                artifacts,
                failing_seed: None,
                diagnostic: (!passed).then(|| diagnostic_tail(&ran.stderr)).flatten(),
                with_rs: None,
            };
            (summary, ran.stderr)
        }
    };

    print_summary(&summary, &stderr, cli.json)?;
    if summary.status == "passed" {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}
