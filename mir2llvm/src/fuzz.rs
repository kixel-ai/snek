//! libFuzzer coverage-guided fuzzing and deterministic corpus replay over lowered Rattle MIR.
//!
//! Strictly **tested only**: Rattle's proof ends at MIR, and fuzzing checks unproved or proved
//! Rattle targets dynamically via `NativeOptions::is_checked` + LLVM AddressSanitizer +
//! LLVM `SanitizerCoverage` (Rattle MIR) and clang ASan + UBSan (C runtime/shims).

use crate::emit::Emitter;
use crate::tools::{self, Image, run_within, save};
use crate::{Facts, Input, Module, NativeOptions, NativeTarget, Options, RUNTIME, Request, Target};
use rattle_ir::interface::SLICE;
use rattle_ir::syntax::Int;
use rattle_ir::types::{Result, Type, Types};
use rattle_lower::export::{self, ExportSchema};
use rattle_lower::mono::{self, RuntimeHook};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(test)]
mod test;

/// Honest verification description of Rattle MIR instrumentation.
pub const RATTLE_MIR_INSTRUMENTATION: &str = "ASan + mir2llvm checked facts (Rattle MIR)";
/// Honest verification description of C runtime and shim instrumentation.
pub const C_RUNTIME_INSTRUMENTATION: &str = "ASan + UBSan (C runtime/shims)";
/// Honest verification description of libFuzzer coverage instrumentation.
pub const COVERAGE_INSTRUMENTATION: &str =
    "LLVM SanitizerCoverage (8-bit counters, PC table, trace-compares, stack-depth)";
/// Symbol emitted by [`translate`] and invoked by the C libFuzzer/replay harnesses.
pub const ENTRY_SYMBOL: &str = "mir2llvm_fuzz_entry";

const DRIVER_C: &str = include_str!("fuzz_driver.c");
const REPLAY_C: &str = include_str!("fuzz_replay.c");

/// How a fuzz target executable is built and run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Coverage-guided libFuzzer binary (`sancov-module` + `asan` + `is_checked` + `libclang_rt.fuzzer`).
    LibFuzzer,
    /// Deterministic sorted-seed replay binary (`asan` + `is_checked`, zero libFuzzer nondeterminism).
    Replay,
}

/// Validates that `target` supports `snek fuzz` on this host, failing closed by name otherwise.
pub fn check_target(target: Target) -> Result<NativeTarget> {
    check_target_for_host(target, NativeTarget::host())
}

pub(crate) fn check_target_for_host(
    target: Target,
    host: Option<NativeTarget>,
) -> Result<NativeTarget> {
    let native = match target {
        Target::Native(
            native @ (NativeTarget::LinuxX64 | NativeTarget::LinuxArm64 | NativeTarget::MacArm64),
        ) => native,
        other => {
            return Err(format!(
                "snek fuzz does not support target `{}` ({}): libFuzzer + ASan + checked MIR is only supported on linux-x64, linux-arm64, and mac-arm64",
                other.name(),
                other.triple()
            ));
        }
    };
    match host {
        Some(current) if current == native => Ok(native),
        Some(current) => Err(format!(
            "snek fuzz runs natively on the host target `{}` and refuses cross-target `{}`",
            current.name(),
            native.name()
        )),
        None => Err(format!(
            "snek fuzz cannot run on this host (requested target `{}`)",
            native.name()
        )),
    }
}

/// Canonical [`NativeOptions`] for fuzzing or deterministic replay.
pub fn options(target: NativeTarget, mode: Mode) -> NativeOptions {
    NativeOptions {
        machine: target.into(),
        facts: Facts::ALL,
        is_checked: true,
        is_sanitized: true,
        is_fuzzed: mode == Mode::LibFuzzer,
        has_debug: true,
        has_simd_report: false,
    }
}

/// The tools from `mir2llvm::tools` required to build a fuzz or replay executable.
pub fn needs(_mode: Mode) -> Vec<&'static str> {
    vec![tools::PLAIN_CLANG, "clang", "opt", "llc"]
}

/// Verifies the required compiler-rt sanitizer/fuzzer runtimes are present and linkable, failing
/// closed by runtime name if absent.
pub fn check_runtimes(target: NativeTarget, mode: Mode) -> Result<Option<PathBuf>> {
    let asan = tools::asan_runtime(target)?;
    if mode == Mode::LibFuzzer {
        let _ = tools::fuzzer_runtime(target)?;
    }
    Ok(Some(asan))
}

/// Validates that `options` did not drop `is_checked`, `is_sanitized`, `Facts::ALL`, or (in
/// `LibFuzzer` mode) `is_fuzzed`.
fn check_options(options: &NativeOptions, expected_fuzzed: Option<bool>) -> Result<()> {
    if !options.is_checked || options.facts != Facts::ALL {
        return Err(
            "snek fuzz refuses to drop `NativeOptions::is_checked` with `Facts::ALL` on Rattle MIR"
                .into(),
        );
    }
    if !options.is_sanitized {
        return Err("snek fuzz refuses to drop LLVM AddressSanitizer on Rattle MIR".into());
    }
    if let Some(want_fuzzed) = expected_fuzzed
        && options.is_fuzzed != want_fuzzed
    {
        return Err(format!(
            "fuzz build options mismatch: `is_fuzzed` is {}, expected {want_fuzzed}",
            options.is_fuzzed
        ));
    }
    Ok(())
}

/// Translates a Rattle fuzz entry point (`fn(&[u8])`) to LLVM IR with checked MIR facts, ASan,
/// and (when `options.is_fuzzed`) SanitizerCoverage hints (`optforfuzzing`).
pub fn translate<'p>(
    program: impl Into<Input<'p>>,
    entry: &str,
    request: &Request,
    options: &NativeOptions,
) -> Result<Module> {
    let program = program.into();
    check_target(options.target().into())?;
    check_options(options, None)?;
    let own = Options::from(options);
    crate::check_for_fuzz(program, request, &own)?;

    let mut types = Types::new(program.program());
    if let Some(it) = request.binding {
        it.check_types(types.program, request.interface)?;
        it.opaque.iter().for_each(|it| types.hide(it));
    }
    let modules = request.interface.iter().map(|interface| export::Module {
        name: None,
        of: &interface.name,
        interface,
    });
    let mut exports = ExportSchema::new(
        modules.collect(),
        request.binding.map(|it| &**it),
        request.stand_ins,
    );
    let named = request.binding.iter().flat_map(|it| it.exports.keys());
    for path in request.exports.iter().chain(named) {
        exports
            .add(&mut types, path, &[])
            .map_err(|error| format!("can't export {path}: {error}"))?;
    }
    let entries = [(entry.to_owned(), Vec::new())];
    let mono_req = mono::Request {
        entries: &entries,
        hooks: &[RuntimeHook::HasKept],
        extern_policy: request
            .binding
            .map_or(mono::ExternPolicy::Refuse, mono::ExternPolicy::Checked),
        model_only: request.model_only,
    };
    let unit = mono::lower(types, exports, &mono_req).finalize()?;
    let mut emitter = Emitter::new(&unit, request, &own, Image::Library);
    let mut written_exports = emitter.exports(request)?;
    written_exports += &emitter.fuzz_entry(entry)?;
    emitter.whole(&written_exports)
}

impl Emitter<'_> {
    /// Emits `mir2llvm_fuzz_entry(ptr %data, i64 %size)` after validating that `entry` has the
    /// Rattle fuzz contract `fn(&[u8])` (returning `()`).
    pub(crate) fn fuzz_entry(&mut self, entry: &str) -> Result<String> {
        let program = &self.unit.program;
        let id = program.function(entry, &[])?;
        let own = program[id].signature.clone()?;
        let is_byte_slice = matches!(
            own.parameters.as_slice(),
            [param] if matches!(
                self.types.get(*param),
                Type::Named(path, args)
                    if path == SLICE
                        && matches!(args.as_slice(), [elem] if *self.types.get(*elem) == Type::Int(Int::U8))
            )
        );
        if !is_byte_slice || *self.types.get(own.result) != Type::Unit {
            let params: Vec<_> = own
                .parameters
                .iter()
                .map(|it| self.types.name(*it))
                .collect();
            return Err(format!(
                "fuzz target `{entry}` must have signature `fn(&[u8])` (returning `()`); found fn({}) -> {}",
                params.join(", "),
                self.types.name(own.result),
            ));
        }
        let sig = self.signature(&own.parameters, own.result)?;
        if sig.parameters != ["ptr", "i64"] || sig.result != "void" {
            return Err(format!(
                "fuzz target `{entry}` lowered to unexpected ABI ({}) -> {}",
                sig.parameters.join(", "),
                sig.result
            ));
        }
        let name = self.function(id);
        let mut code = self.code(ENTRY_SYMBOL, ENTRY_SYMBOL, None);
        code.line(format_args!("call fastcc void {name}(ptr %a0, i64 %a1)"));
        code.line(format_args!("ret void"));
        let head = format!("\ndefine void @{ENTRY_SYMBOL}(ptr %a0, i64 %a1) #0");
        Ok(self.defined(&head, code))
    }
}

/// Compiles and links a translated fuzz or replay module into a native executable.
///
/// Uses [`tools::opt_for`] (the single source of truth mapping `NativeOptions` to LLVM `opt`
/// passes and flags) for lowered MIR, and compiles `runtime.c`, the fuzz/replay C harness, and
/// any extra C shims with clang ASan + UBSan (`-fsanitize-trap=undefined`) plus `fuzzer-no-link`
/// in [`Mode::LibFuzzer`].
#[allow(clippy::too_many_arguments)]
pub fn build(
    module: &Module,
    options: &NativeOptions,
    mode: Mode,
    level: u32,
    extra_c_sources: &[PathBuf],
    folder: &Path,
    output: &Path,
    limit: Duration,
) -> Result<PathBuf> {
    let target = check_target(options.target().into())?;
    check_options(options, Some(mode == Mode::LibFuzzer))?;
    tools::check_level(level)?;
    module.check(options, Image::Library)?;
    let asan_path = check_runtimes(target, mode)?;

    std::fs::create_dir_all(folder).map_err(|it| format!("{}: {it}", folder.display()))?;

    let mut modules = vec![module.clone()];
    if module.needs_wide {
        modules.push(crate::wide(options)?);
    }

    let mut objects = Vec::new();
    for (index, unit) in modules.iter().enumerate() {
        let mut input = save(folder.join(format!("unit{index}.ll")), &unit.text)?;
        let obj = input.with_extension("o");
        let bc = input.with_extension("bc");
        if let Some(mut opt) = tools::opt_for(level, options, &input, &bc) {
            run_within(&mut opt, limit)?;
            input = bc;
        }
        run_within(&mut tools::llc(&input, level, &obj), limit)?;
        objects.push(obj);
    }

    let runtime_c = save(folder.join("runtime.c"), RUNTIME)?;
    let harness_c = match mode {
        Mode::LibFuzzer => save(folder.join("fuzz_driver.c"), DRIVER_C)?,
        Mode::Replay => save(folder.join("fuzz_replay.c"), REPLAY_C)?,
    };

    let c_sanitize = match mode {
        Mode::LibFuzzer => "-fsanitize=fuzzer-no-link,address,undefined",
        Mode::Replay => "-fsanitize=address,undefined",
    };

    let compile_c = |source: &Path, out_obj: &Path, is_runtime: bool| -> Result<()> {
        let mut clang = tools::clang(target)?;
        clang.args([
            "-std=c23",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fPIC",
            "-fno-stack-protector",
            c_sanitize,
            "-fsanitize-trap=undefined",
            "-c",
        ]);
        if is_runtime {
            for op in crate::whole::OPAQUE {
                clang.arg(format!("-fno-builtin-{op}"));
            }
        }
        clang.arg(source).arg("-o").arg(out_obj);
        run_within(&mut clang, limit).map(|_| ())
    };

    let runtime_o = folder.join("runtime.o");
    compile_c(&runtime_c, &runtime_o, true)?;
    objects.push(runtime_o);

    let harness_o = folder.join("harness.o");
    compile_c(&harness_c, &harness_o, false)?;
    objects.push(harness_o);

    for (index, extra) in extra_c_sources.iter().enumerate() {
        let obj = folder.join(format!("extra{index}.o"));
        compile_c(extra, &obj, false)?;
        objects.push(obj);
    }

    let mut link = tools::clang(target)?;
    let link_sanitize = match mode {
        Mode::LibFuzzer => "-fsanitize=fuzzer,address,undefined",
        Mode::Replay => "-fsanitize=address,undefined",
    };
    link.args([
        link_sanitize,
        "-fsanitize-trap=undefined",
        "-pthread",
        "-lm",
    ]);
    if target.is_apple()
        && let Some(asan_dir) = asan_path.as_deref().and_then(Path::parent)
    {
        link.arg(format!("-Wl,-rpath,{}", asan_dir.display()));
    }
    link.args(&objects).arg("-o").arg(output);
    run_within(&mut link, limit)?;
    Ok(output.to_path_buf())
}
