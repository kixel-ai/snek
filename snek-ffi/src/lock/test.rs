//! What a change of a library breaks for its callers in C, and what it doesn't.

use super::*;
use crate::ir::{
    Access, AsyncFunction, Closure, Enum, Field, Form, Function, Int, Mutability, Object, Opaque,
    Param, Receiver, Record, Type, Variant,
};

fn function(path: &[&str], params: &[Type], ok: Type) -> Function {
    Function {
        path: path.iter().map(|it| it.to_string()).collect(),
        docs: "Docs.".into(),
        receiver: None,
        params: (params.iter().enumerate())
            .map(|(n, ty)| Param {
                name: format!("p{n}"),
                ty: ty.clone(),
            })
            .collect(),
        ok,
        err: None,
        holds: false,
        rebuilds: false,
        total: true,
        no_foreign_callback: true,
        no_block: true,
        loans: vec![None],
        access: Access::Call,
    }
}

/// A page with one method, and a function.
fn api() -> Api {
    let pages = Type::Ref(Mutability::Not, Box::new(Type::Slice(0)));
    let mut size = function(&["c", "Page", "size"], &[pages], Type::Int(Int::U64));
    size.receiver = Some(Receiver::Ref);
    let page = Object {
        path: vec!["c".into(), "Page".into()],
        docs: "Docs.".into(),
        form: Form::Hidden,
        sync: true,
        lifetimes: 0,
        methods: vec![function(&["c", "Page", "new"], &[], Type::Object(0)), size],
    };
    Api {
        objects: vec![page],
        functions: vec![function(
            &["c", "sum"],
            &[Type::Int(Int::U32)],
            Type::Int(Int::U32),
        )],
        crates: vec!["c".into()],
        ..Api::default()
    }
}

/// What the change breaks, of a lock that went through its text.
fn breaks(change: impl FnOnce(&mut Api)) -> String {
    let text = Lock::new(&api(), "c").text().unwrap();
    let mut now = api();
    change(&mut now);
    let breaks = Lock::read(&text)
        .unwrap()
        .breaks(&Lock::new(&now, "c"), &[Language::C]);
    breaks.unwrap().join("\n")
}

#[test]
fn what_no_caller_sees() {
    assert_eq!(breaks(|_| {}), "");
    assert_eq!(breaks(|it| it.functions[0].docs = "Others.".into()), "");
    let more = function(&["c", "more"], &[], Type::Unit);
    assert_eq!(breaks(|it| it.functions.insert(0, more)), "");
    // No declaration has it, and a binding made anew reads it anew.
    assert_eq!(breaks(|it| it.functions[0].no_block = false), "");
}

#[test]
fn what_is_gone_or_changed() {
    assert!(breaks(|it| it.functions.clear()).contains("`c_sum` is gone"));
    let changed = breaks(|it| it.functions[0].params[0].ty = Type::Int(Int::U64));
    assert!(
        changed.contains("`c_sum` was")
            && changed.contains("uint32_t p0")
            && changed.contains("uint64_t p0"),
        "{changed}"
    );
    let failing = breaks(|it| {
        it.functions[0].err = Some(Type::Int(Int::U8));
        it.functions[0].loans.push(None);
    });
    assert!(failing.contains("`c_sum` was"), "{failing}");
}

/// C declares each of these as before.
#[test]
fn what_c_does_not_show() {
    let maybe = |ty: Type| Type::Option(Box::new(ty));
    let made = breaks(|it| it.objects[0].methods[0].ok = maybe(Type::Object(0)));
    assert!(
        made.starts_with("`c::Page::new` had the types") && made.contains("c::Page\""),
        "{made}"
    );
}

/// A new type takes the number of an old one.
#[test]
fn types_with_other_numbers() {
    let moved = breaks(|it| {
        let mut other = it.objects[0].clone();
        other.path[1] = "Other".into();
        other.methods.clear();
        it.objects.insert(0, other);
        it.objects[1].methods[0].ok = Type::Object(1);
        let pages = Type::Ref(Mutability::Not, Box::new(Type::Slice(1)));
        it.objects[1].methods[1].params[0].ty = pages;
    });
    assert_eq!(moved, "");
}

#[test]
fn a_handle_that_one_call_at_a_time_uses() {
    assert_eq!(
        breaks(|it| it.objects[0].sync = false),
        "`c::Page` isn't `Sync` anymore"
    );
}

#[test]
fn other_rules() {
    let mut old = Lock::new(&api(), "c");
    old.rules = 0;
    let breaks = old.breaks(&Lock::new(&api(), "c"), &[Language::C]).unwrap();
    assert_eq!(
        breaks,
        ["the C ABI of everything: its rules were 0 and are 4"]
    );
}

#[test]
fn a_changed_discriminant_before_another_enum() {
    let mut old = api();
    for name in ["First", "Last"] {
        old.enums.push(crate::ir::Enum {
            path: vec!["c".into(), name.into()],
            docs: String::new(),
            variants: vec![crate::ir::Variant {
                name: "Only".into(),
                docs: String::new(),
                discriminant: 0,
                fields: Vec::new(),
                tuple: false,
            }],
            methods: Vec::new(),
            is_kind: false,
        });
    }
    let mut now = old.clone();
    now.enums[0].variants[0].discriminant = 1;
    let changes = Lock::new(&old, "c")
        .breaks(&Lock::new(&now, "c"), &[Language::C])
        .unwrap();
    assert_eq!(changes.len(), 1);
    assert!(changes[0].starts_with("`c_First` was"), "{changes:?}");
}

/// `sum`, which a task can run too.
fn with_task(api: &mut Api) {
    let u32 = Type::Option(Box::new(Type::Int(Int::U32)));
    api.async_functions = vec![AsyncFunction {
        function: api.functions[0].clone(),
        callback: Closure {
            is_mut: false,
            params: vec![Type::Bool, Type::Bool, u32],
            ok: Type::Unit,
            err: None,
        },
    }];
}

#[test]
fn a_task_of_a_call() {
    assert_eq!(breaks(with_task), "");
    let mut old = api();
    with_task(&mut old);
    let text = Lock::new(&old, "c").text().unwrap();
    let old = Lock::read(&text).unwrap();
    let gone = old
        .breaks(&Lock::new(&api(), "c"), &[Language::C])
        .unwrap()
        .join("\n");
    for name in [
        "c_sum_async",
        "c_sum_async_callback",
        "c_task_cancel",
        "c_shutdown",
    ] {
        assert!(gone.contains(&format!("`{name}` is gone")), "{gone}");
    }
}

#[test]
fn not_a_lock() {
    assert!(Lock::read("{}").is_err_and(|it| it.starts_with("api.json: ")));
}

#[test]
fn additions_are_reported_separately_from_breaks() {
    let mut now = api();
    now.functions.push(function(&["c", "new"], &[], Type::Unit));
    let changes = Lock::new(&api(), "c")
        .changes(&Lock::new(&now, "c"), &[Language::C])
        .unwrap();
    assert!(changes.breaks.is_empty());
    assert!(changes.additions.iter().any(|it| it.contains("c_new")));
}

/// A lock with what these languages get, as [`native`] writes it of an API of their own.
fn locked(own: &[(Language, Surface)]) -> Lock {
    let mut lock = Lock::new(&api(), "c");
    lock.callers = own.iter().cloned().collect();
    Lock::read(&lock.text().unwrap()).unwrap()
}

/// What a language gets of this API.
fn surface(language: Language, own: &Api, poll: Option<&[String; 2]>) -> Surface {
    let base = items(&Lock::new(&api(), "c").api, None, None).unwrap();
    as_c(
        &base,
        &items(&own.without_docs(), poll, Some(language)).unwrap(),
    )
}

/// What the change breaks for those who call an extension in this language, of a lock that went through its text.
fn breaks_of(language: Language, change: impl FnOnce(&mut Api)) -> String {
    let mut now = api();
    change(&mut now);
    let [old, new] = [&api(), &now].map(|it| locked(&[(language, surface(language, it, None))]));
    old.breaks(&new, &[language]).unwrap().join("\n")
}

#[test]
fn names_and_facts_are_part_of_what_python_and_kotlin_get() {
    for language in [Language::Python, Language::Kotlin] {
        let of = |change: fn(&mut Api)| breaks_of(language, change);
        assert_eq!(of(|_| {}), "");
        assert_eq!(of(|it| it.functions[0].docs = "Others.".into()), "");
        let renamed = of(|it| it.functions[0].params[0].name = "other".into());
        assert!(renamed.contains("`c::sum()` was"), "{renamed}");
        assert!(renamed.starts_with(language.name()), "{renamed}");
        let waits = of(|it| it.functions[0].no_block = false);
        assert!(waits.ends_with("`c::sum()` may now wait"), "{waits}");
        let calls = of(|it| it.functions[0].no_foreign_callback = false);
        assert!(calls.ends_with("may now call foreign code"), "{calls}");
        let panics = of(|it| _ = it.may_panic.insert(it.functions[0].path.clone()));
        assert!(panics.ends_with("`c::sum()` may now panic"), "{panics}");
        let shared = of(|it| it.objects[0].sync = false);
        assert!(
            shared.ends_with("`c::Page` isn't `Sync` anymore"),
            "{shared}"
        );
        assert!(of(|it| it.functions.clear()).ends_with("`c::sum()` is gone"));
        // More is no break, and what one didn't have yet neither.
        let more = |it: &mut Api| it.functions.push(function(&["c", "more"], &[], Type::Unit));
        assert_eq!(breaks_of(language, more), "");
    }
    // A fact that a caller gains.
    let mut old = api();
    old.functions[0].no_block = false;
    let [old, new] =
        [&old, &api()].map(|it| locked(&[(Language::Python, surface(Language::Python, it, None))]));
    assert_eq!(old.breaks(&new, &[Language::Python]).unwrap(), [""; 0]);
}

#[test]
fn another_poll_breaks_kotlin() {
    let of = |poll: Option<[&str; 2]>| {
        let poll = poll.map(|it| it.map(String::from));
        locked(&[(
            Language::Kotlin,
            surface(Language::Kotlin, &api(), poll.as_ref()),
        )])
    };
    let old = of(Some(["c::poll", "c::wakes"]));
    let breaks = |new: &Lock| old.breaks(new, &[Language::Kotlin]).unwrap();
    assert_eq!(breaks(&old), [""; 0]);
    assert!(breaks(&of(Some(["c::poll", "c::other"])))[0].contains("c::other"));
    assert!(breaks(&of(None))[0].ends_with("is gone"));
    assert_eq!(of(None).breaks(&old, &[Language::Kotlin]).unwrap(), [""; 0]);
}

#[test]
fn a_language_is_compared_alone_and_only_with_what_the_lock_says_of_it() {
    let web = |text: &str| {
        let all = [("Api.c.sum".to_owned(), text.to_owned())];
        (Language::Web, Surface::Declares(all.into()))
    };
    let refused = |language| (language, Surface::Refused("no \"reason\"".into()));
    let old = locked(&[web("(arg0: number): U53"), refused(Language::Node)]);
    let new = locked(&[web("(arg0: bigint): U53"), refused(Language::Node)]);
    let breaks = |old: &Lock, new: &Lock, language| old.breaks(new, &[language]).unwrap();
    assert_eq!(breaks(&old, &new, Language::C), [""; 0]);
    assert_eq!(breaks(&old, &new, Language::Node), [""; 0]);
    let [changed] = &breaks(&old, &new, Language::Web)[..] else {
        panic!("one break");
    };
    assert!(changed.contains("(arg0: number)") && changed.contains("(arg0: bigint)"));

    // It said nothing.
    let nothing = Lock::new(&api(), "c");
    assert!(breaks(&nothing, &new, Language::Web)[0].contains("didn't say"));
    assert!(new.breaks(&nothing, &[Language::Web]).is_err());
    // It has none anymore, or its first.
    let gone = locked(&[refused(Language::Web)]);
    assert!(breaks(&old, &gone, Language::Web)[0].contains("no \"reason\""));
    let changes = gone.changes(&old, &[Language::Web]).unwrap();
    assert_eq!((changes.breaks.len(), changes.additions.len()), (0, 1));
    // C itself may be the one without.
    let no_c = locked(&[refused(Language::C)]);
    assert_eq!(breaks(&no_c, &no_c, Language::C), [""; 0]);
    assert_eq!(breaks(&old, &no_c, Language::C).len(), 1);
}

/// The hash that a binding compares with its glue's is of this, and a change of it makes the MIR of all glue stale.
#[test]
fn the_contract_of_c_says_nothing_of_the_others() {
    assert_eq!(RULES, 4);
    let api = api();
    let text = serde_json::to_string(&Lock::new(&api, "c")).unwrap();
    assert!(text.starts_with(r#"{"library":"c","rules":4,"api":{"#));
    assert!(!text.contains("callers"));
    // Pinned against base (`origin/main`) so `Lock::new`, `contract_hash`, and `native_contract_hash`
    // stay byte-identical and invalidate zero glue crates.
    let abi = Abi::new(&api, "c").unwrap();
    assert_eq!(crate::header::contract_hash(&abi), 0x02db612ccafab0c2);
    assert_eq!(
        crate::header::native_contract_hash(&abi),
        0x2bde9445ac84f6dd
    );

    // Committed C glue manifests attest the exact same `contract_hash` on real crates.
    for (folder, glue_manifest, prefix) in [
        ("../rattle/slab", "../rattle/slab_c/snek.toml", "slab"),
        (
            "../rattle/moq_wire",
            "../rattle/moq_wire_c/snek.toml",
            "moq_wire",
        ),
        ("../ffi", "../rattle/snek_moq_c/snek.toml", "snek_moq"),
    ] {
        let library = crate::read(Path::new(folder), Caller::C).unwrap();
        let abi = Abi::new(&library.api, prefix).unwrap();
        let witness = format!("{prefix}_abi_{:016x}", crate::header::contract_hash(&abi));
        let manifest = std::fs::read_to_string(glue_manifest).unwrap();
        assert!(
            manifest.contains(&witness),
            "{glue_manifest} lacked {witness}"
        );
    }
}

/// Build a round-tripped lock from `api` whose `Python` and `Kotlin` surfaces come from `items(..., Some(language))`.
fn projected_lock(api: &Api) -> Lock {
    let mut lock = Lock::new(api, "c");
    let base = items(&lock.api, None, None).unwrap();
    for language in [Language::Python, Language::Kotlin] {
        let own = items(&lock.api, None, Some(language)).unwrap();
        lock.callers.insert(language, as_c(&base, &own));
    }
    Lock::read(&lock.text().unwrap()).unwrap()
}

/// Build a pre-upgrade lock with empty `Surface::AsC.has` (raw IR spellings only) for Python and Kotlin.
fn raw_only_lock(api: &Api) -> Lock {
    let mut lock = Lock::new(api, "c");
    for language in [Language::Python, Language::Kotlin] {
        lock.callers.insert(
            language,
            Surface::AsC {
                lacks: BTreeSet::new(),
                has: BTreeMap::new(),
            },
        );
    }
    Lock::read(&lock.text().unwrap()).unwrap()
}

#[test]
fn emitted_parameter_names_catch_generator_only_escape_transitions() {
    let mut sample = api();
    // Kotlin escapes `base` -> `base_`, `work` -> `work_`, `work_` -> `work__` (stored bare, without backticks).
    // Python escapes `from` -> `from_`, `self` -> `self_`.
    let mut kt_fn = function(
        &["c", "run"],
        &[
            Type::Int(Int::U32),
            Type::Int(Int::U32),
            Type::Int(Int::U32),
        ],
        Type::Unit,
    );
    kt_fn.params[0].name = "base".into();
    kt_fn.params[1].name = "work".into();
    kt_fn.params[2].name = "work_".into();
    let mut py_fn = function(
        &["c", "pick"],
        &[Type::Int(Int::U32), Type::Int(Int::U32)],
        Type::Unit,
    );
    py_fn.params[0].name = "from".into();
    py_fn.params[1].name = "self".into();
    sample.functions.push(kt_fn.clone());
    sample.functions.push(py_fn.clone());
    let async_cb = Closure {
        is_mut: false,
        params: vec![Type::Bool, Type::Bool, Type::Bool],
        ok: Type::Unit,
        err: None,
    };
    sample.async_functions.push(AsyncFunction {
        function: kt_fn,
        callback: async_cb.clone(),
    });
    sample.async_functions.push(AsyncFunction {
        function: py_fn,
        callback: async_cb,
    });

    let now = projected_lock(&sample);
    let text = now.text().unwrap();
    // Bare Kotlin identifiers, never lexical backticks.
    assert!(!text.contains('`'), "{text}");

    let Surface::AsC { has: kt_has, .. } = &now.callers[&Language::Kotlin] else {
        panic!("expected AsC");
    };
    assert_eq!(
        kt_has["c::run()"]["params"],
        json!([
            ["base_", {"Int": "U32"}],
            ["work_", {"Int": "U32"}],
            ["work__", {"Int": "U32"}]
        ])
    );
    assert_eq!(
        kt_has["async c::run()"]["params"],
        json!([
            ["base_", {"Int": "U32"}],
            ["work_", {"Int": "U32"}],
            ["work__", {"Int": "U32"}]
        ])
    );
    // Unescaped function stays out of `has`.
    assert!(!kt_has.contains_key("c::sum()"));

    let Surface::AsC { has: py_has, .. } = &now.callers[&Language::Python] else {
        panic!("expected AsC");
    };
    assert_eq!(
        py_has["c::pick()"]["params"],
        json!([["from_", {"Int": "U32"}], ["self_", {"Int": "U32"}]])
    );
    assert_eq!(
        py_has["async c::pick()"]["params"],
        json!([["from_", {"Int": "U32"}], ["self_", {"Int": "U32"}]])
    );
    assert!(!py_has.contains_key("c::sum()"));

    // Positive control: identical emitted lock has zero breaks.
    assert_eq!(
        now.breaks(&now, &[Language::C, Language::Python, Language::Kotlin])
            .unwrap(),
        [""; 0]
    );

    // Generator-only escape transition (or pre-upgrade raw-only lock) under unchanged MIR:
    // refused by item name for Python and Kotlin, while C stays compatible.
    let raw_old = raw_only_lock(&sample);
    assert_eq!(raw_old.breaks(&now, &[Language::C]).unwrap(), [""; 0]);
    let kt_breaks = raw_old.breaks(&now, &[Language::Kotlin]).unwrap();
    assert!(
        kt_breaks.iter().any(|it| it.contains("`c::run()` was")),
        "{kt_breaks:?}"
    );
    assert!(
        kt_breaks
            .iter()
            .any(|it| it.contains("`async c::run()` was")),
        "{kt_breaks:?}"
    );
    let py_breaks = raw_old.breaks(&now, &[Language::Python]).unwrap();
    assert!(
        py_breaks.iter().any(|it| it.contains("`c::pick()` was")),
        "{py_breaks:?}"
    );
    assert!(
        py_breaks
            .iter()
            .any(|it| it.contains("`async c::pick()` was")),
        "{py_breaks:?}"
    );

    // Negative control: a later generator-only escape change (e.g. `work_` -> `work___`) under unchanged MIR is caught.
    let mut later = Lock::read(&text).unwrap();
    if let Some(Surface::AsC { has, .. }) = later.callers.get_mut(&Language::Kotlin) {
        has.get_mut("c::run()").unwrap()["params"][1][0] = json!("work___");
    }
    let later = Lock::read(&later.text().unwrap()).unwrap();
    let drift = now.breaks(&later, &[Language::Kotlin]).unwrap();
    assert_eq!(drift.len(), 1, "{drift:?}");
    assert!(
        drift[0].contains("`c::run()` was") && drift[0].contains("work___"),
        "{drift:?}"
    );
    assert_eq!(now.breaks(&later, &[Language::C]).unwrap(), [""; 0]);
}

#[test]
fn emitted_fields_and_renamed_items_are_recorded_and_catch_transitions() {
    let mut sample = api();
    let field = |name: &str| Field {
        name: name.into(),
        docs: String::new(),
        ty: Type::Int(Int::U32),
    };
    // Transparent record renamed to `SnekRange` in Kotlin, with Kotlin-escaped (`data`, `0`) and Python-escaped (`from`) fields.
    sample.records.push(Record {
        path: vec!["c".into(), "Range".into()],
        docs: String::new(),
        fields: vec![field("data"), field("0"), field("from")],
        tuple: false,
        methods: Vec::new(),
        opaque: None,
    });
    // Opaque record renamed to `SnekFrame` in Kotlin -> `{"hidden": true, "emitted_name": "SnekFrame"}`.
    sample.records.push(Record {
        path: vec!["c".into(), "Frame".into()],
        docs: String::new(),
        fields: Vec::new(),
        tuple: false,
        methods: Vec::new(),
        opaque: Some(Opaque { size: 12, align: 4 }),
    });
    // Unrenamed opaque record -> stays `"hidden"` and out of `has`.
    sample.records.push(Record {
        path: vec!["c".into(), "Token".into()],
        docs: String::new(),
        fields: Vec::new(),
        tuple: false,
        methods: Vec::new(),
        opaque: Some(Opaque { size: 8, align: 8 }),
    });
    // Enum renamed to `SnekError` in Kotlin, with tuple field `0` -> `_0`, `data` -> `data_`, and `from` -> `from_` in Python.
    sample.enums.push(Enum {
        path: vec!["c".into(), "Error".into()],
        docs: String::new(),
        variants: vec![
            Variant {
                name: "Code".into(),
                docs: String::new(),
                discriminant: 0,
                fields: vec![field("0")],
                tuple: true,
            },
            Variant {
                name: "Named".into(),
                docs: String::new(),
                discriminant: 1,
                fields: vec![field("data"), field("from")],
                tuple: false,
            },
        ],
        methods: Vec::new(),
        is_kind: false,
    });
    // Object renamed to `SnekString` in Kotlin; unrenamed protocol methods (`Eq`/`Hash`) stay out of Python `has`.
    let mut eq = function(&["c", "String", "eq"], &[Type::Int(Int::U32)], Type::Bool);
    eq.receiver = Some(Receiver::Ref);
    eq.access = Access::Eq;
    let mut py_kw_method = function(&["c", "String", "from"], &[], Type::Unit);
    py_kw_method.receiver = Some(Receiver::Ref);
    sample.objects.push(Object {
        path: vec!["c".into(), "String".into()],
        docs: String::new(),
        form: Form::String,
        sync: true,
        lifetimes: 0,
        methods: vec![eq, py_kw_method],
    });
    // Python-renamed class (`None` -> `None_`, multi-segment `from::Item` -> `from__Item`), free fn (`from` -> `from_`), and async fn (`from` -> `from__async`).
    sample.records.push(Record {
        path: vec!["c".into(), "None".into()],
        docs: String::new(),
        fields: Vec::new(),
        tuple: false,
        methods: Vec::new(),
        opaque: Some(Opaque { size: 8, align: 8 }),
    });
    sample.objects.push(Object {
        path: vec!["c".into(), "from".into(), "Item".into()],
        docs: String::new(),
        form: Form::Hidden,
        sync: true,
        lifetimes: 0,
        methods: Vec::new(),
    });
    let py_free = function(&["c", "from"], &[], Type::Unit);
    sample.functions.push(py_free.clone());
    sample.async_functions.push(AsyncFunction {
        function: py_free,
        callback: Closure {
            is_mut: false,
            params: vec![Type::Bool, Type::Bool, Type::Bool],
            ok: Type::Unit,
            err: None,
        },
    });

    let now = projected_lock(&sample);
    let Surface::AsC { has: kt_has, .. } = &now.callers[&Language::Kotlin] else {
        panic!("expected AsC");
    };
    assert_eq!(kt_has["c::Range"]["emitted_name"], json!("SnekRange"));
    assert_eq!(
        kt_has["c::Range"]["fields"],
        json!([
            ["data_", {"Int": "U32"}],
            ["_0", {"Int": "U32"}],
            ["from", {"Int": "U32"}]
        ])
    );
    assert_eq!(
        kt_has["c::Frame"],
        json!({"hidden": true, "emitted_name": "SnekFrame"})
    );
    assert!(!kt_has.contains_key("c::Token"));
    assert_eq!(kt_has["c::Error"]["emitted_name"], json!("SnekError"));
    assert_eq!(
        kt_has["c::Error"]["variants"][0][2],
        json!([["_0", {"Int": "U32"}]])
    );
    assert_eq!(
        kt_has["c::Error"]["variants"][1][2],
        json!([["data_", {"Int": "U32"}], ["from", {"Int": "U32"}]])
    );
    assert_eq!(kt_has["c::String"]["emitted_name"], json!("SnekString"));

    let Surface::AsC { has: py_has, .. } = &now.callers[&Language::Python] else {
        panic!("expected AsC");
    };
    assert_eq!(
        py_has["c::None"],
        json!({"hidden": true, "emitted_name": "None_"})
    );
    assert!(!py_has.contains_key("c::Token"));
    assert!(!py_has.contains_key("c::String::eq()"));
    assert_eq!(py_has["c::from::Item"]["emitted_name"], json!("from__Item"));
    assert_eq!(py_has["c::String::from()"]["emitted_name"], json!("from_"));
    // `Python::name` runs `segment` (escaping `"from"` -> `"from_"`) and then `escape` on the joined free-function path (`"from__"`).
    assert_eq!(py_has["c::from()"]["emitted_name"], json!("from__"));
    assert_eq!(
        py_has["async c::from()"]["emitted_name"],
        json!("from___async")
    );
    assert_eq!(
        py_has["c::Range"]["fields"],
        json!([
            ["data", {"Int": "U32"}],
            ["0", {"Int": "U32"}],
            ["from_", {"Int": "U32"}]
        ])
    );

    // Pre-upgrade raw-only lock fails closed by item name for every diverged item.
    let raw_old = raw_only_lock(&sample);
    assert_eq!(raw_old.breaks(&now, &[Language::C]).unwrap(), [""; 0]);
    let kt_breaks = raw_old
        .breaks(&now, &[Language::Kotlin])
        .unwrap()
        .join("\n");
    for item in ["`c::Range`", "`c::Frame`", "`c::Error`", "`c::String`"] {
        assert!(kt_breaks.contains(item), "{item} missing:\n{kt_breaks}");
    }
    let py_breaks = raw_old
        .breaks(&now, &[Language::Python])
        .unwrap()
        .join("\n");
    for item in [
        "`c::None`",
        "`c::from::Item`",
        "`c::String::from()`",
        "`c::from()`",
        "`async c::from()`",
        "`c::Range`",
        "`c::Error`",
    ] {
        assert!(py_breaks.contains(item), "{item} missing:\n{py_breaks}");
    }

    // Generator-only transition from renamed back to unrenamed (e.g. `SnekFrame` -> `hidden`) is caught.
    let mut unrenamed = Lock::read(&now.text().unwrap()).unwrap();
    if let Some(Surface::AsC { has, .. }) = unrenamed.callers.get_mut(&Language::Kotlin) {
        has.remove("c::Frame");
    }
    let drift = now
        .breaks(&unrenamed, &[Language::Kotlin])
        .unwrap()
        .join("\n");
    assert!(
        drift.contains("`c::Frame` was") && drift.contains("SnekFrame") && drift.contains("hidden"),
        "{drift}"
    );
}

#[test]
fn fail_closed_on_unknown_fields_and_omitted_languages() {
    let lock = projected_lock(&api());
    // Unknown field inside `Surface::AsC` is rejected by name.
    let mut value: Value = serde_json::from_str(&lock.text().unwrap()).unwrap();
    value["callers"]["kotlin"]["as_c"]["extra"] = json!(true);
    let err = Lock::read(&value.to_string()).err().unwrap();
    assert!(err.contains("unknown field `extra`"), "{err}");

    // Omitted language fails closed rather than comparing raw-vs-raw.
    let no_callers = Lock::new(&api(), "c");
    for language in [Language::Python, Language::Kotlin] {
        let breaks = no_callers.breaks(&lock, &[language]).unwrap();
        assert_eq!(
            breaks,
            [format!(
                "{}: api.json didn't say what it had, so any of that may be gone",
                language.name()
            )]
        );
    }
}

#[test]
fn lock_text_ordering_is_deterministic_with_emitted_overrides() {
    let mut first = api();
    for name in ["z_fn", "a_fn"] {
        let mut f = function(&["c", name], &[Type::Int(Int::U32)], Type::Unit);
        f.params[0].name = "work".into();
        first.functions.push(f);
    }
    let mut second = api();
    for name in ["a_fn", "z_fn"] {
        let mut f = function(&["c", name], &[Type::Int(Int::U32)], Type::Unit);
        f.params[0].name = "work".into();
        second.functions.push(f);
    }
    let first_lock = projected_lock(&first);
    let second_lock = projected_lock(&second);
    let Surface::AsC { has: first_has, .. } = &first_lock.callers[&Language::Kotlin] else {
        panic!("expected AsC");
    };
    let Surface::AsC {
        has: second_has, ..
    } = &second_lock.callers[&Language::Kotlin]
    else {
        panic!("expected AsC");
    };
    // `has` keys are sorted identically regardless of API declaration order, and round-trip identically.
    assert_eq!(
        first_has.keys().collect::<Vec<_>>(),
        vec!["c::a_fn()", "c::z_fn()"]
    );
    assert_eq!(first_has, second_has);
    let text = first_lock.text().unwrap();
    assert_eq!(Lock::read(&text).unwrap().text().unwrap(), text);
}

#[test]
fn emitted_lock_spellings_match_generated_kotlin_and_python_source() {
    let mut sample = Api {
        crates: vec!["c".into()],
        ..Api::default()
    };
    let field = |name: &str| Field {
        name: name.into(),
        docs: String::new(),
        ty: Type::Int(Int::U32),
    };
    sample.records.push(Record {
        path: vec!["c".into(), "Range".into()],
        docs: String::new(),
        fields: vec![field("data"), field("from")],
        tuple: false,
        methods: Vec::new(),
        opaque: None,
    });
    sample.records.push(Record {
        path: vec!["c".into(), "Frame".into()],
        docs: String::new(),
        fields: Vec::new(),
        tuple: false,
        methods: Vec::new(),
        opaque: Some(Opaque { size: 12, align: 4 }),
    });
    sample.enums.push(Enum {
        path: vec!["c".into(), "Error".into()],
        docs: String::new(),
        variants: vec![Variant {
            name: "Code".into(),
            docs: String::new(),
            discriminant: 0,
            fields: vec![field("0")],
            tuple: true,
        }],
        methods: Vec::new(),
        is_kind: false,
    });
    let mut run = function(
        &["c", "from"],
        &[
            Type::Int(Int::U32),
            Type::Int(Int::U32),
            Type::Int(Int::U32),
        ],
        Type::Unit,
    );
    run.params[0].name = "work".into();
    run.params[1].name = "from".into();
    run.params[2].name = "self".into();
    sample.functions.push(run.clone());
    sample.async_functions.push(AsyncFunction {
        function: run,
        callback: Closure {
            is_mut: false,
            params: vec![Type::Bool, Type::Bool, Type::Bool],
            ok: Type::Unit,
            err: None,
        },
    });

    let library = Library {
        name: "c".into(),
        api: sample.clone(),
        sources: Default::default(),
    };
    let kt_files = crate::kotlin::files(&library).unwrap();
    let kt = kt_files
        .iter()
        .find_map(|(path, text)| (path == "kotlin/Bindings.kt").then_some(text.as_str()))
        .unwrap();
    let py_files = crate::python::files(&library).unwrap();
    let py = py_files
        .iter()
        .find_map(|(path, text)| (path == "c/__init__.pyi").then_some(text.as_str()))
        .unwrap();

    let lock = projected_lock(&sample);
    let Surface::AsC { has: kt_has, .. } = &lock.callers[&Language::Kotlin] else {
        panic!("expected AsC");
    };
    let kt_range = kt_has["c::Range"]["emitted_name"].as_str().unwrap();
    let kt_range_field = kt_has["c::Range"]["fields"][0][0].as_str().unwrap();
    let kt_frame = kt_has["c::Frame"]["emitted_name"].as_str().unwrap();
    let kt_error = kt_has["c::Error"]["emitted_name"].as_str().unwrap();
    let kt_error_field = kt_has["c::Error"]["variants"][0][2][0][0].as_str().unwrap();
    let kt_param0 = kt_has["c::from()"]["params"][0][0].as_str().unwrap();
    let kt_param2 = kt_has["c::from()"]["params"][2][0].as_str().unwrap();
    assert!(
        kt.contains(&format!(
            "data class {kt_range}(val `{kt_range_field}`: Long"
        )),
        "{kt}"
    );
    assert!(kt.contains(&format!("class {kt_frame} ")), "{kt}");
    assert!(
        kt.contains(&format!("sealed interface {kt_error} {{"))
            && kt.contains(&format!(
                "data class `{kt_error}_Code`(val `{kt_error_field}`: Long)"
            )),
        "{kt}"
    );
    assert!(
        kt.contains(&format!(
            "fun from(`{kt_param0}`: Long, `from`: Long, `{kt_param2}`: Long)"
        )),
        "{kt}"
    );
    assert!(
        kt.contains(&format!(
            "suspend fun from_async(`{kt_param0}`: Long, `from`: Long, `{kt_param2}`: Long)"
        )),
        "{kt}"
    );

    let Surface::AsC { has: py_has, .. } = &lock.callers[&Language::Python] else {
        panic!("expected AsC");
    };
    let py_fn = py_has["c::from()"]["emitted_name"].as_str().unwrap();
    let py_async = py_has["async c::from()"]["emitted_name"].as_str().unwrap();
    let py_param1 = py_has["c::from()"]["params"][1][0].as_str().unwrap();
    let py_param2 = py_has["c::from()"]["params"][2][0].as_str().unwrap();
    let py_range_field1 = py_has["c::Range"]["fields"][1][0].as_str().unwrap();
    assert!(
        py.contains(&format!(
            "def {py_fn}(work: _builtins.int, {py_param1}: _builtins.int, {py_param2}: _builtins.int)"
        )),
        "{py}"
    );
    assert!(
        py.contains(&format!(
            "async def {py_async}(work: _builtins.int, {py_param1}: _builtins.int, {py_param2}: _builtins.int)"
        )),
        "{py}"
    );
    assert!(
        py.contains(&format!(
            "def from_fields(data: _builtins.int, {py_range_field1}: _builtins.int)"
        )),
        "{py}"
    );
}

#[test]
fn emitted_spellings_cover_exported_external_crate_types() {
    let mut method = function(
        &["app", "String", "from"],
        &[Type::Int(Int::U32), Type::Int(Int::U32)],
        Type::Unit,
    );
    method.receiver = Some(Receiver::Ref);
    method.params[0].name = "work".into();
    method.params[1].name = "from".into();
    let sample = Api {
        crates: vec!["app".into()],
        objects: vec![Object {
            path: vec!["app".into(), "String".into()],
            docs: String::new(),
            form: Form::Hidden,
            sync: true,
            lifetimes: 0,
            methods: vec![method],
        }],
        records: vec![Record {
            path: vec!["app".into(), "None".into()],
            docs: String::new(),
            fields: Vec::new(),
            tuple: false,
            methods: Vec::new(),
            opaque: Some(Opaque { size: 8, align: 8 }),
        }],
        ..Api::default()
    };
    let mut sources = crate::collect::Sources::default();
    sources.types.insert(
        vec!["app".into(), "String".into()],
        "external_dep::inner::String".into(),
    );
    sources.types.insert(
        vec!["app".into(), "None".into()],
        "external_dep::inner::None".into(),
    );
    sources.functions.insert(
        vec!["app".into(), "String".into(), "from".into()],
        "external_dep::inner::String::from".into(),
    );
    let library = Library {
        name: "app".into(),
        api: sample.clone(),
        sources,
    };
    let kt_files = crate::kotlin::files(&library).unwrap();
    let kt = kt_files
        .iter()
        .find_map(|(path, text)| (path == "kotlin/Bindings.kt").then_some(text.as_str()))
        .unwrap();
    let py_files = crate::python::files(&library).unwrap();
    let py = py_files
        .iter()
        .find_map(|(path, text)| (path == "app/__init__.pyi").then_some(text.as_str()))
        .unwrap();

    let mut lock = Lock::new(&library.api, &library.name);
    let base = items(&lock.api, None, None).unwrap();
    for language in [Language::Python, Language::Kotlin] {
        let own = items(&library.api.without_docs(), None, Some(language)).unwrap();
        lock.callers.insert(language, as_c(&base, &own));
    }
    let lock = Lock::read(&lock.text().unwrap()).unwrap();
    let Surface::AsC { has: kt_has, .. } = &lock.callers[&Language::Kotlin] else {
        panic!("expected AsC");
    };
    assert_eq!(kt_has["app::String"]["emitted_name"], json!("SnekString"));
    assert_eq!(
        kt_has["app::String::from()"]["params"][0][0],
        json!("work_")
    );
    assert!(kt.contains("class SnekString "), "{kt}");
    assert!(kt.contains("`work_`: Long"), "{kt}");

    let Surface::AsC { has: py_has, .. } = &lock.callers[&Language::Python] else {
        panic!("expected AsC");
    };
    assert_eq!(
        py_has["app::None"],
        json!({"hidden": true, "emitted_name": "None_"})
    );
    assert_eq!(
        py_has["app::String::from()"]["emitted_name"],
        json!("from_")
    );
    assert_eq!(
        py_has["app::String::from()"]["params"][1][0],
        json!("from_")
    );
    assert!(py.contains("class None_:"), "{py}");
    assert!(
        py.contains("def from_(self, work: _builtins.int, from_: _builtins.int)"),
        "{py}"
    );
}

/// `waits` has no C form, which the file says without the folder of this checkout.
#[test]
fn a_refusal_is_the_same_in_each_checkout() {
    let relative = Path::new("../rattle/waits");
    let whole = relative.canonicalize().unwrap();
    let text = |folder| Lock::of(folder, &Language::ALL).unwrap().text().unwrap();
    assert_eq!(text(relative), text(&whole));
    let root = whole.parent().unwrap().parent().unwrap();
    assert!(!text(&whole).contains(root.to_str().unwrap()));
    assert!(text(&whole).contains(r#""c":{"refused":"no C form of opaque"#));
}

/// `boundary` says that it may panic.
#[test]
fn javascript_is_told_which_crates_never_panic() {
    let all = |folder: &str| never_panics(Path::new(folder)).unwrap();
    let slab = all("../rattle/slab");
    assert_eq!(slab.keys().collect::<Vec<_>>(), ["that it never panics"]);
    assert!(all("../rattle/boundary").is_empty());
    let library = all("../ffi");
    assert!(
        library.contains_key("that slab never panics"),
        "{library:?}"
    );

    // Only native glue reads a crate with a driver behind it.
    let root = tempfile::tempdir().unwrap();
    for name in ["rattle", "snek.toml"] {
        let real = Path::new("..").join(name).canonicalize().unwrap();
        std::os::unix::fs::symlink(real, root.path().join(name)).unwrap();
    }
    let folder = root.path().join("library");
    std::fs::create_dir(&folder).unwrap();
    let manifest =
        "name = \"driven\"\n[[crates]]\ncrate = \"courier\"\nexports = [\"courier::queue::*\"]\n";
    std::fs::write(folder.join("library.toml"), manifest).unwrap();
    let driven = never_panics(&folder).unwrap();
    assert!(
        driven.contains_key("that courier never panics"),
        "{driven:?}"
    );

    let of = |all: BTreeMap<String, String>| locked(&[(Language::Node, Surface::Declares(all))]);
    let (calm, not) = (of(slab), of(BTreeMap::new()));
    let breaks = calm.breaks(&not, &[Language::Node]).unwrap();
    assert_eq!(breaks, ["node: `that it never panics` is gone"]);
    assert_eq!(not.breaks(&calm, &[Language::Node]).unwrap(), [""; 0]);
}
