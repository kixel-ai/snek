use super::*;
use rattle_ir::parse::parse;

const FUZZ_MIR: &str = "\
type core::slice::RefSlice<t0> { variant(non_null, usize) }
fn sample::fuzz_ok(_0: t1) -> unit {
    term t0 = u8
    term t1 = core::slice::RefSlice<t0>
    return 0:unit
}
fn sample::fuzz_overflow(_0: t1) -> unit {
    term t0 = u8
    term t1 = core::slice::RefSlice<t0>
    let _1: u32
    let _2: u32
    _1 = 4294967295:u32
    _2 = add.strict u32 _1, 1:u32
    return 0:unit
}
fn sample::wrong_sig(_0: u32) -> u32 {
    return _0
}
";

#[test]
fn pipeline_and_flags_map_options_from_one_place() {
    let target = NativeTarget::LinuxX64;
    let plain = NativeOptions::new(target);
    assert_eq!(tools::pipeline(0, plain), "");
    assert!(tools::opt_flags(plain).is_empty());
    assert!(tools::opt_for(0, plain, Path::new("a.ll"), Path::new("a.bc")).is_none());

    let replay = options(target, Mode::Replay);
    assert!(replay.is_checked);
    assert!(replay.is_sanitized);
    assert!(!replay.is_fuzzed);
    assert_eq!(replay.facts, Facts::ALL);
    assert_eq!(tools::pipeline(1, replay), "default<O1>,asan");
    assert!(tools::opt_flags(replay).is_empty());

    let fuzzed = options(target, Mode::LibFuzzer);
    assert!(fuzzed.is_checked);
    assert!(fuzzed.is_sanitized);
    assert!(fuzzed.is_fuzzed);
    assert_eq!(fuzzed.facts, Facts::ALL);
    assert_eq!(tools::pipeline(1, fuzzed), "default<O1>,sancov-module,asan");
    assert_eq!(tools::pipeline(0, fuzzed), "sancov-module,asan");
    assert_eq!(tools::opt_flags(fuzzed), &tools::SANCOV_FLAGS);
    let opt = tools::opt_for(1, fuzzed, Path::new("a.ll"), Path::new("a.bc")).unwrap();
    let args: Vec<_> = opt.get_args().map(|a| a.to_string_lossy()).collect();
    assert!(
        args.iter()
            .any(|a| a == "-passes=default<O1>,sancov-module,asan")
    );
    for flag in tools::SANCOV_FLAGS {
        assert!(args.iter().any(|a| a == flag), "missing {flag} in {args:?}");
    }
}

#[test]
fn unsupported_and_cross_targets_fail_closed_by_name() {
    for bad in [
        Target::Wasm32,
        Target::Native(NativeTarget::WindowsX64),
        Target::Native(NativeTarget::WindowsArm64),
        Target::Native(NativeTarget::AndroidArm64),
        Target::Native(NativeTarget::AndroidX64),
        Target::Native(NativeTarget::IosArm64),
        Target::Native(NativeTarget::MacX64),
    ] {
        let err = check_target_for_host(bad, Some(NativeTarget::LinuxX64)).unwrap_err();
        assert!(
            err.contains(bad.name()),
            "expected error to name {}: {err}",
            bad.name()
        );
    }

    // Supported targets pass when matching host, fail closed when cross-target.
    assert_eq!(
        check_target_for_host(
            Target::Native(NativeTarget::LinuxX64),
            Some(NativeTarget::LinuxX64)
        ),
        Ok(NativeTarget::LinuxX64)
    );
    assert_eq!(
        check_target_for_host(
            Target::Native(NativeTarget::LinuxArm64),
            Some(NativeTarget::LinuxArm64)
        ),
        Ok(NativeTarget::LinuxArm64)
    );
    assert_eq!(
        check_target_for_host(
            Target::Native(NativeTarget::MacArm64),
            Some(NativeTarget::MacArm64)
        ),
        Ok(NativeTarget::MacArm64)
    );

    let cross = check_target_for_host(
        Target::Native(NativeTarget::MacArm64),
        Some(NativeTarget::LinuxX64),
    )
    .unwrap_err();
    assert!(
        cross.contains("mac-arm64") && cross.contains("linux-x64"),
        "{cross}"
    );
}

#[test]
fn translate_validates_signature_and_emits_checked_fuzzed_ir() {
    let Some(host) = NativeTarget::host().filter(|t| {
        matches!(
            t,
            NativeTarget::LinuxX64 | NativeTarget::LinuxArm64 | NativeTarget::MacArm64
        )
    }) else {
        return;
    };
    let program = parse(FUZZ_MIR).unwrap();
    let opts = options(host, Mode::LibFuzzer);
    let module = translate(
        &program,
        "sample::fuzz_overflow",
        &Request::default(),
        &opts,
    )
    .unwrap();
    assert!(
        module
            .text
            .contains("define void @mir2llvm_fuzz_entry(ptr %a0, i64 %a1) #0")
    );
    assert!(module.text.contains("sanitize_address"));
    assert!(module.text.contains("optforfuzzing"));
    assert!(module.text.contains("call void @mir2llvm_holds("));
    // Checked facts must NOT emit unchecked nuw/nsw assumptions to LLVM.
    assert!(!module.text.contains("add nuw "));
    assert!(!module.text.contains("add nsw "));

    // Standard `mir2llvm::translate` MUST still refuse Facts::ALL on an unproved program,
    // both with `is_checked = false` and with `is_checked = true` (preserving ProvenProgram).
    for is_checked in [false, true] {
        let mut standard = NativeOptions::new(host);
        standard.facts = Facts::ALL;
        standard.is_checked = is_checked;
        let err = crate::translate(
            &program,
            &Request {
                exports: &["sample::fuzz_overflow".to_string()],
                ..Request::default()
            },
            standard,
        )
        .unwrap_err();
        assert!(
            err.contains("LLVM is told a fact only"),
            "is_checked={is_checked}: {err}"
        );
    }

    // Wrong fuzz signature fails closed.
    let err = translate(&program, "sample::wrong_sig", &Request::default(), &opts).unwrap_err();
    assert!(err.contains("fn(&[u8])"), "{err}");

    // Dropping is_sanitized or is_checked fails closed.
    let mut no_asan = opts;
    no_asan.is_sanitized = false;
    let err = translate(&program, "sample::fuzz_ok", &Request::default(), &no_asan).unwrap_err();
    assert!(err.contains("AddressSanitizer"), "{err}");

    let mut no_checked = opts;
    no_checked.is_checked = false;
    let err = translate(
        &program,
        "sample::fuzz_ok",
        &Request::default(),
        &no_checked,
    )
    .unwrap_err();
    assert!(err.contains("is_checked"), "{err}");
}

#[test]
fn runtime_candidates_cover_linux_and_macos_and_refuse_others() {
    assert!(tools::fuzzer_runtime_candidates(NativeTarget::LinuxX64).is_ok());
    assert!(tools::fuzzer_runtime_candidates(NativeTarget::LinuxArm64).is_ok());
    assert_eq!(
        tools::fuzzer_runtime_candidates(NativeTarget::MacArm64).unwrap(),
        &["libclang_rt.fuzzer_osx.a"]
    );
    let err = tools::fuzzer_runtime_candidates(NativeTarget::WindowsX64).unwrap_err();
    assert!(err.contains("windows-x64"), "{err}");
}
