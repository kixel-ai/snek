use super::*;

fn sample_cli() -> Fuzz {
    Fuzz {
        krate: "sample".into(),
        target: "fuzz_parse".into(),
        platform: None,
        from_mir: false,
        allow_stale_mir: false,
        level: 1,
        replay: None,
        minimize: None,
        merge: None,
        with_rs: false,
        corpus: Vec::new(),
        artifacts: None,
        runs: Some(100),
        seed: Some(1),
        max_total_time: None,
        timeout: 10,
        rss_limit_mb: 512,
        max_len: Some(64),
        json: false,
    }
}

#[test]
fn validates_target_and_resource_bounds_fail_closed() {
    let mut bad_wasm = sample_cli();
    bad_wasm.platform = Some("wasm32".into());
    let err = validate_cli(&bad_wasm).unwrap_err().to_string();
    assert!(err.contains("wasm32"), "{err}");

    let mut bad_win = sample_cli();
    bad_win.platform = Some("windows-x64".into());
    let err = validate_cli(&bad_win).unwrap_err().to_string();
    assert!(err.contains("windows-x64"), "{err}");

    let mut zero_rss = sample_cli();
    zero_rss.rss_limit_mb = 0;
    assert!(validate_cli(&zero_rss).is_err());

    let mut zero_timeout = sample_cli();
    zero_timeout.timeout = 0;
    assert!(validate_cli(&zero_timeout).is_err());

    let mut zero_runs = sample_cli();
    zero_runs.runs = Some(0);
    assert!(validate_cli(&zero_runs).is_err());

    let mut zero_time = sample_cli();
    zero_time.max_total_time = Some(0);
    assert!(validate_cli(&zero_time).is_err());

    let mut zero_len = sample_cli();
    zero_len.max_len = Some(0);
    assert!(validate_cli(&zero_len).is_err());

    let mut empty_merge = sample_cli();
    empty_merge.merge = Some(PathBuf::from("/tmp/out"));
    assert!(validate_cli(&empty_merge).is_err());
}

#[test]
fn normalize_entry_prefixes_crate_name_once() {
    assert_eq!(
        normalize_entry("moq_wire", "fuzz_decode").unwrap(),
        "moq_wire::fuzz_decode"
    );
    assert_eq!(
        normalize_entry("moq_wire", "fuzz::decode").unwrap(),
        "moq_wire::fuzz::decode"
    );
    assert_eq!(
        normalize_entry("moq_wire", "moq_wire::fuzz_decode").unwrap(),
        "moq_wire::fuzz_decode"
    );
    assert!(normalize_entry("moq_wire", "   ").is_err());
}

#[test]
fn collect_seeds_sorts_deterministically_and_refuses_empty_or_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let empty = dir.path().join("empty");
    fs::create_dir(&empty).unwrap();
    assert!(collect_seeds(&empty).is_err());

    let corpus = dir.path().join("corpus");
    fs::create_dir_all(corpus.join("sub")).unwrap();
    fs::write(corpus.join("z_seed"), b"z").unwrap();
    fs::write(corpus.join("a_seed"), b"a").unwrap();
    fs::write(corpus.join("sub/m_seed"), b"m").unwrap();
    let seeds = collect_seeds(&corpus).unwrap();
    let names: Vec<_> = seeds
        .iter()
        .map(|p| {
            p.strip_prefix(fs::canonicalize(&corpus).unwrap())
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(names, vec!["a_seed", "sub/m_seed", "z_seed"]);

    // Single regular file works too.
    let single = collect_seeds(&corpus.join("a_seed")).unwrap();
    assert_eq!(single.len(), 1);

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(corpus.join("a_seed"), corpus.join("link")).unwrap();
        let err = collect_seeds(&corpus).unwrap_err().to_string();
        assert!(err.contains("symlink"), "{err}");
    }
}

#[test]
fn json_summary_reports_tested_tier_and_honest_instrumentation() {
    let summary = Summary {
        schema_version: 1,
        verification_tier: "tested",
        krate: "sample".into(),
        target: "sample::fuzz_parse".into(),
        platform: "linux-x64",
        mode: RunMode::Fuzz,
        instrumentation: InstrumentationReport {
            rattle_mir: RATTLE_MIR_INSTRUMENTATION,
            c_runtime: C_RUNTIME_INSTRUMENTATION,
            coverage: Some(COVERAGE_INSTRUMENTATION),
        },
        limits: LimitsReport {
            runs: Some(1000),
            seed: Some(1),
            max_total_time_secs: None,
            timeout_secs: 10,
            rss_limit_mb: 512,
            max_len: Some(64),
        },
        status: "passed",
        exit_code: 0,
        seeds_executed: 1000,
        corpus_dir: Some("/tmp/corpus".into()),
        artifacts: Vec::new(),
        failing_seed: None,
        diagnostic: None,
        with_rs: None,
    };
    let text = serde_json::to_string(&summary).unwrap();
    assert!(text.contains("\"verification_tier\":\"tested\""));
    assert!(text.contains("ASan + mir2llvm checked facts (Rattle MIR)"));
    assert!(text.contains("ASan + UBSan (C runtime/shims)"));
    assert!(!text.to_lowercase().contains("proven"));
}

#[test]
fn parses_libfuzzer_run_counts_and_replay_ok() {
    let sample = "#2\tINITED cov: 3\n#42\tNEW cov: 4\nDone 1234 runs in 0 second(s)\n";
    assert_eq!(parse_libfuzzer_runs(sample), 1234);
    assert_eq!(parse_replay_ok("REPLAY_OK 7\n"), Some(7));
    assert_eq!(parse_replay_ok("oops\n"), None);
}
