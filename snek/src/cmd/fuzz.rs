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
use snek::manifest::{Manifest, module_name};
use snek::plan::{Kind, Mode as PlanMode, Plan};
use snek::session::Policy;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::mpsc;
use std::time::Duration;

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
    pub(super) stdout: String,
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
/// compiling the current Rattle sources via `Host` and `Mode::EntryMir`.
fn load_program(
    repo: &Repo,
    manifest: &Manifest,
    folder: &str,
    entry: &str,
    cli: &Fuzz,
) -> Result<(Program, Option<rattle_ir::interface::Interface>)> {
    if cli.from_mir {
        if !cli.allow_stale_mir {
            crate::ensure_named_fresh(repo, manifest, std::slice::from_ref(&cli.krate))?;
        }
        let crate_dir = repo.folder(folder);
        let package = rattle_ir::proof::package(&crate_dir)
            .map_err(|it| anyhow!("cannot load committed MIR for `{folder}`: {it}"))?;
        return Ok((package.program, Some(package.interface)));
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
    Ok((program, None))
}

fn read_capped(pipe: Option<impl Read>) -> String {
    let mut buf = Vec::new();
    if let Some(mut pipe) = pipe {
        let mut chunk = [0_u8; 8192];
        while let Ok(n) = pipe.read(&mut chunk) {
            if n == 0 {
                break;
            }
            if buf.len() < MAX_CAPTURE_BYTES {
                let take = n.min(MAX_CAPTURE_BYTES.saturating_sub(buf.len()));
                if let Some(slice) = chunk.get(..take) {
                    buf.extend_from_slice(slice);
                }
            }
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Runs a fuzzed or replay binary with a cleared minimal environment, dedicated working
/// directory, `RLIMIT_CORE = 0`, `RLIMIT_CPU`, and a parent wall-clock watchdog.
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
        unsafe {
            cmd.pre_exec(move || {
                let core = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                let _ = libc::setrlimit(libc::RLIMIT_CORE, &core);
                let cpu = libc::rlimit {
                    rlim_cur: cpu_limit as libc::rlim_t,
                    rlim_max: cpu_limit as libc::rlim_t,
                };
                let _ = libc::setrlimit(libc::RLIMIT_CPU, &cpu);
                Ok(())
            });
        }
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to launch `{}`", binary.display()))?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (tx, rx) = mpsc::channel();
    let err_thread = std::thread::spawn(move || read_capped(stderr_pipe));
    std::thread::spawn(move || {
        let stdout = read_capped(stdout_pipe);
        let stderr = err_thread.join().unwrap_or_default();
        let _ = tx.send((stdout, stderr));
    });

    let (stdout, mut stderr, timed_out) = match rx.recv_timeout(wall_limit) {
        Ok((out, err)) => (out, err, false),
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            let (out, err) = rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
            (out, err, true)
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
    let exit_code = if timed_out {
        124
    } else {
        status.code().unwrap_or(1)
    };
    Ok(BoundedRun {
        success: !timed_out && status.success(),
        exit_code,
        stdout,
        stderr,
    })
}

pub(super) fn parse_replay_ok(stdout: &str) -> Option<u64> {
    stdout.lines().rev().find_map(|line| {
        line.trim()
            .strip_prefix("REPLAY_OK ")
            .and_then(|n| n.trim().parse::<u64>().ok())
    })
}

pub(super) fn read_failing_seed_index(status_file: &Path) -> Option<u64> {
    let bytes = fs::read(status_file).ok()?;
    let arr: [u8; 8] = bytes.get(..8)?.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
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

    let (program, interface) = load_program(&repo, &manifest, &folder, &entry, &cli)?;
    let options = fuzz::options(native_target, build_mode);
    let model_only = manifest.model_only();
    let request = Request {
        interface: interface.as_ref(),
        model_only: &model_only,
        ..Request::default()
    };
    let llvm_module = fuzz::translate(&program, &entry, &request, &options)
        .map_err(|it| anyhow!("cannot lower fuzz target `{entry}`: {it}"))?;

    let base_dir = repo.root.join(".tmp/fuzz").join(&module).join(slug(&entry));
    let work_dir = base_dir.join(format!("work-{}", mode.label()));
    let run_dir = base_dir.join("run");
    fs::create_dir_all(&work_dir)?;
    fs::create_dir_all(&run_dir)?;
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

    let wall_secs = effective_max_total_time
        .map(|t| t.saturating_add(30))
        .unwrap_or_else(|| cli.timeout.saturating_mul(30).max(300));
    let wall_limit = Duration::from_secs(wall_secs);
    let cpu_limit_secs = wall_secs.saturating_add(60);

    let (summary, stderr) = match mode {
        RunMode::Replay => {
            let seeds = replay_seeds.as_deref().unwrap_or(&[]);
            let manifest_file = run_dir.join("replay_manifest.nul");
            let status_file = run_dir.join("replay_status.bin");
            write_manifest(&manifest_file, seeds)?;
            fs::write(&status_file, [0_u8; 8])?;
            let max_len = cli.max_len.unwrap_or(DEFAULT_REPLAY_MAX_LEN);
            let args = vec![
                manifest_file.as_os_str().to_os_string(),
                cli.timeout.to_string().into(),
                cli.rss_limit_mb.to_string().into(),
                max_len.to_string().into(),
                status_file.as_os_str().to_os_string(),
            ];
            let ran = run_bounded(&binary, &args, &run_dir, wall_limit, cpu_limit_secs)?;
            let reported = parse_replay_ok(&ran.stdout);
            let native_passed = ran.success && reported == Some(seeds.len() as u64);
            let native_failing = if native_passed {
                None
            } else {
                read_failing_seed_index(&status_file)
                    .and_then(|idx| usize::try_from(idx).ok())
                    .and_then(|idx| seeds.get(idx))
                    .map(|p| p.display().to_string())
            };
            let native_executed = if native_passed {
                seeds.len() as u64
            } else {
                read_failing_seed_index(&status_file)
                    .map(|idx| idx.saturating_add(1).min(seeds.len() as u64))
                    .unwrap_or(0)
            };

            #[cfg_attr(not(feature = "rs"), allow(unused_mut))]
            let mut combined_stderr = ran.stderr;
            let with_rs: Option<WithRsReport> = if cli.with_rs {
                #[cfg(feature = "rs")]
                {
                    let rs_out = replay_rs::run_rs_replay(
                        &program,
                        &entry,
                        &work_dir,
                        &run_dir,
                        &manifest_file,
                        seeds,
                        cli.timeout,
                        cli.rss_limit_mb,
                        max_len,
                        wall_limit,
                        cpu_limit_secs,
                    )?;
                    if !rs_out.passed && !rs_out.stderr.trim().is_empty() {
                        if !combined_stderr.is_empty() {
                            combined_stderr.push('\n');
                        }
                        combined_stderr.push_str("--- mir2rs replay stderr ---\n");
                        combined_stderr.push_str(&rs_out.stderr);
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
                artifacts: Vec::new(),
                failing_seed: native_failing,
                diagnostic: (!overall_passed)
                    .then(|| diagnostic_tail(&combined_stderr))
                    .flatten(),
                with_rs,
            };
            (summary, combined_stderr)
        }
        RunMode::Fuzz | RunMode::Merge | RunMode::Minimize => {
            let artifacts_dir = match &cli.artifacts {
                Some(dir) => resolve_abs(dir)?,
                None => resolve_abs(&base_dir.join("artifacts"))?,
            };
            fs::create_dir_all(&artifacts_dir)?;
            let before_artifacts = list_artifact_files(&artifacts_dir);

            let mut args: Vec<OsString> = vec![
                format!("-rss_limit_mb={}", cli.rss_limit_mb).into(),
                format!("-timeout={}", cli.timeout).into(),
                format!("-artifact_prefix={}/", artifacts_dir.display()).into(),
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
            let mut exact_minimized: Option<PathBuf> = None;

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
                    let min_out = artifacts_dir.join("minimized-crash");
                    if min_out.exists() {
                        let _ = fs::remove_file(&min_out);
                    }
                    args.push("-minimize_crash=1".into());
                    args.push(format!("-exact_artifact_path={}", min_out.display()).into());
                    args.push(crash.into_os_string());
                    exact_minimized = Some(min_out);
                }
                RunMode::Replay => {}
            }

            let ran = run_bounded(&binary, &args, &run_dir, wall_limit, cpu_limit_secs)?;
            let after_artifacts = list_artifact_files(&artifacts_dir);
            let mut artifacts: Vec<String> = after_artifacts
                .difference(&before_artifacts)
                .map(|p| p.display().to_string())
                .collect();
            if let Some(min_path) = exact_minimized
                && min_path.is_file()
            {
                let text = min_path.display().to_string();
                if !artifacts.contains(&text) {
                    artifacts.push(text);
                }
            }
            artifacts.sort();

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
