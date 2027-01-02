use super::*;

#[test]
fn unreached_instantiations_do_not_share_a_bare_path_allowlist_entry() {
    let mut entry = Entry::new("fixture", LINUX_X64);
    entry
        .others
        .insert((Kind::Unreached, "generic<u32>".into()));
    let verdicts = vec![
        Verdict {
            kind: Kind::Unreached,
            name: "f1.generic".into(),
            path: "generic<u32>".into(),
            findings: Vec::new(),
        },
        Verdict {
            kind: Kind::Unreached,
            name: "f2.generic".into(),
            path: "generic<u64>".into(),
            findings: Vec::new(),
        },
    ];
    assert!(compare(&entry, &verdicts[..1], false, true));
    assert!(!compare(&entry, &verdicts, false, true));
    entry.others = BTreeSet::from([(Kind::Unreached, "generic".into())]);
    assert!(!compare(&entry, &verdicts, false, true));
}

#[test]
fn colliding_coverage_keys_fail_closed() {
    let mut entry = Entry::new("fixture", LINUX_X64);
    entry
        .others
        .insert((Kind::Unreached, "generic<u32>".into()));
    let both_unreached = vec![
        Verdict {
            kind: Kind::Unreached,
            name: "f1.generic".into(),
            path: "generic<u32>".into(),
            findings: Vec::new(),
        },
        Verdict {
            kind: Kind::Unreached,
            name: "f2.generic".into(),
            path: "generic<u32>".into(),
            findings: Vec::new(),
        },
    ];
    assert!(!compare(&entry, &both_unreached, false, true));

    let mixed = vec![
        Verdict {
            kind: Kind::Validated,
            name: "f1.generic".into(),
            path: "generic<u32>".into(),
            findings: Vec::new(),
        },
        Verdict {
            kind: Kind::Unreached,
            name: "f2.generic".into(),
            path: "generic<u32>".into(),
            findings: Vec::new(),
        },
    ];
    assert!(!compare(&entry, &mixed, false, true));
}

#[test]
fn duplicate_allowlist_entries_are_refused() {
    let snek = [LINUX_X64, Target::Wasm32];
    for (list, item) in [
        ("unreached", "generic<u32>"),
        ("refused", "t::f"),
        ("untranslated", "t::f"),
        ("exports", "t::f"),
    ] {
        let text = format!("[fixture]\n{list} = [\"{item}\", \"{item}\"]\n");
        let result = parse(&text, &snek).map(|it| it.len());
        assert!(
            result
                .as_ref()
                .is_err_and(|err| err.contains("duplicate") && err.contains(item)),
            "{text}: {result:?}"
        );
    }
}

#[test]
fn keys_that_a_run_would_ignore_are_refused() {
    let snek = [LINUX_X64, Target::Wasm32];
    let count = |text: &str, targets: &[Target]| parse(text, targets).map(|it| it.len());
    let refused = |text: &str, targets: &[Target], why: &str| {
        let result = count(text, targets);
        assert!(
            result.as_ref().is_err_and(|it| it.contains(why)),
            "{text}: {result:?}"
        );
    };
    for (key, value, gate, sweep) in [
        ("native", "[\"linux-arm64\"]", 3, 11),
        ("simd", "true", 4, 13),
        ("units", "4", 3, 13),
    ] {
        let text = format!("[fixture]\n{key} = {value}\n");
        assert_eq!(count(&text, &TARGETS), Ok(gate));
        assert_eq!(count(&text, &[]), Ok(sweep));
        refused(&text, &snek, key);
    }
    let arm = "[fixture.linux-arm64]\nunreached = [\"generic<u32>\"]\n";
    assert_eq!(count(arm, &snek), Ok(2));
    for targets in [TARGETS.as_slice(), &[]] {
        refused(arm, targets, "linux-arm64");
    }
    for targets in [TARGETS.as_slice(), &[], &snek] {
        refused("[fixture]\nweb = true\n", targets, "wasm32 table");
        assert!(count("[fixture.wasm32]\nweb = true\n", targets).is_ok());
    }
}

#[test]
fn only_the_repository_gate_has_exemptions() {
    let snek = [LINUX_X64, Target::Wasm32];
    for key in ["shadow-exempt = [\"a\"]", "[excluded]\na = \"b\""] {
        assert_eq!(parse(key, &TARGETS).map(|it| it.len()), Ok(0));
        assert!(parse(key, &snek).is_err_and(|it| it.contains("own gate")));
    }
}
