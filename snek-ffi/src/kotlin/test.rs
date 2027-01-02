use super::*;

#[test]
fn no_fast_loop() {
    let api = crate::read(
        std::path::Path::new("../rattle/slab"),
        crate::Caller::Kotlin,
    )
    .unwrap()
    .api;
    let (owner, f) = api.all().find(|(_, f)| f.name() == "first").unwrap();
    assert!(leaf(f, owner.as_ref()));
    let mut looping = f.clone();
    // The transitive MIR effect of adding a loop, keeping the same plain signature.
    looping.no_block = false;
    assert!(!leaf(&looping, owner.as_ref()));
    let loop_in_mir = api
        .functions
        .iter()
        .find(|f| f.name() == "cache_cases")
        .unwrap();
    assert!(!loop_in_mir.no_block);
    assert!(!leaf(loop_in_mir, None));
}

#[test]
fn opaque_values_have_native_content_equality_and_hashes() {
    for (folder, equals, hashes) in [("../rattle/moq_track", 5, 5), ("../rattle/slab", 3, 3)] {
        let library = crate::read(std::path::Path::new(folder), crate::Caller::Kotlin).unwrap();
        let files = super::files(&library).unwrap();
        let bindings = files
            .iter()
            .find_map(|(path, text)| (path == "kotlin/Bindings.kt").then_some(text))
            .unwrap();
        assert_eq!(bindings.matches("override fun equals").count(), equals);
        assert_eq!(bindings.matches("override fun hashCode").count(), hashes);
        assert!(!bindings.contains("bytes.contentEquals"));
    }
}

/// `moq_auth` has an `Answer`. What only async functions need keeps no name from a library without any.
#[test]
fn a_type_named_as_what_is_common() {
    for (folder, suspends) in [("../rattle/moq_auth", false), ("kotlin/gates", true)] {
        let library = crate::read(std::path::Path::new(folder), crate::Caller::Kotlin).unwrap();
        let files = super::files(&library).unwrap();
        let has = |text: &str| files.iter().any(|(_, it)| it.contains(text));
        assert_eq!(has("class TaskAnswer"), suspends);
        assert_eq!(has("import kotlinx.coroutines"), suspends);
        assert_eq!(has("class Answer"), !suspends);
    }
}

#[test]
fn reader_pump_helpers_are_private_to_bindings() {
    let library = crate::read(
        std::path::Path::new("../rattle/moq_track"),
        crate::Caller::Kotlin,
    )
    .unwrap();
    let files = super::files(&library).unwrap();
    let bindings = files
        .iter()
        .find_map(|(path, text)| (path == "kotlin/Bindings.kt").then_some(text))
        .unwrap();
    for method in [
        "internal fun Engine_poll",
        "internal fun Engine_pop_woken",
        "internal fun Engine_hold",
        "internal fun Engine_close_reader",
    ] {
        assert!(bindings.contains(method), "{method}");
    }
}

/// Only a name that `runtime.kt` declares is reserved.
#[test]
fn a_type_may_be_named_nursery() {
    let named = |name: &str| {
        let mut library = crate::read(
            std::path::Path::new("../rattle/slab"),
            crate::Caller::Kotlin,
        )
        .unwrap();
        let objects = &mut library.api.objects;
        let object = objects.iter_mut().find(|it| it.form == Form::Hidden);
        *object.unwrap().path.last_mut().unwrap() = name.into();
        super::files(&library)
    };
    let files = named("Nursery").unwrap();
    let (_, bindings) = files
        .iter()
        .find(|(path, _)| *path == "kotlin/Bindings.kt")
        .unwrap();
    assert_eq!(
        bindings.matches("class Nursery").count(),
        2,
        "it and its Ref"
    );
    assert_eq!(bindings.matches("class NurseryRef").count(), 1);
    assert!(!include_str!("runtime.kt").contains("Nursery"));
    assert_eq!(
        named("Cleanup").unwrap_err(),
        "duplicate Kotlin class Cleanup"
    );
}

fn with_record(folder: &str, name: &str) -> Result<Files> {
    let mut library = crate::read(std::path::Path::new(folder), crate::Caller::Kotlin).unwrap();
    let crate_name = library.api.crates[0].clone();
    library.api.records.push(crate::ir::Record {
        path: vec![crate_name, name.into()],
        docs: String::new(),
        fields: vec![crate::ir::Field {
            name: "value".into(),
            docs: String::new(),
            ty: Type::Int(Int::U64),
        }],
        tuple: false,
        methods: Vec::new(),
        opaque: None,
    });
    super::files(&library)
}

#[test]
fn reserved_runtime_and_stdlib_types_are_refused() {
    for name in [
        "PhantomReference",
        "ReferenceQueue",
        "ConcurrentHashMap",
        "Thread",
        "AutoCloseable",
        "Runnable",
        "IllegalStateException",
        "InterruptedException",
        "ThreadLocal",
        "ByteBuffer",
        "ByteOrder",
        "System",
        "Math",
        "Long",
        "Int",
        "Boolean",
        "Any",
        "Nothing",
    ] {
        assert_eq!(
            with_record("../rattle/slab", name).unwrap_err(),
            format!("duplicate Kotlin class {name}"),
            "{name}"
        );
    }
}

#[test]
fn reader_and_async_types_are_reserved_only_when_used() {
    for name in [
        "ReaderPump",
        "ReaderStep",
        "CancellationException",
        "CompletableDeferred",
        "Flow",
        "Throwable",
    ] {
        let files = with_record("../rattle/slab", name).unwrap_or_else(|e| panic!("{name}: {e}"));
        let bindings = files
            .iter()
            .find_map(|(path, text)| (path == "kotlin/Bindings.kt").then_some(text))
            .unwrap();
        assert!(bindings.contains(&format!("data class {name}(")), "{name}");
    }
    for name in [
        "ReaderPump",
        "ReaderStep",
        "CancellationException",
        "CompletableDeferred",
        "Flow",
    ] {
        assert_eq!(
            with_record("../rattle/moq_track", name).unwrap_err(),
            format!("duplicate Kotlin class {name}"),
            "{name}"
        );
    }
    for name in [
        "TaskGiven",
        "TaskStarted",
        "TaskAnswer",
        "Dispatchers",
        "EmptyCoroutineContext",
        "Throwable",
    ] {
        assert_eq!(
            with_record("kotlin/gates", name).unwrap_err(),
            format!("duplicate Kotlin class {name}"),
            "{name}"
        );
    }
}

#[test]
fn frame_is_renamed_not_rejected_unless_snek_frame_collides() {
    let library = crate::read(
        std::path::Path::new("../rattle/slab"),
        crate::Caller::Kotlin,
    )
    .unwrap();
    let files = super::files(&library).unwrap();
    let bindings = files
        .iter()
        .find_map(|(path, text)| (path == "kotlin/Bindings.kt").then_some(text))
        .unwrap();
    assert!(bindings.contains("class SnekFrame "));
    assert_eq!(
        with_record("../rattle/slab", "SnekFrame").unwrap_err(),
        "duplicate Kotlin class SnekFrame"
    );
}

#[test]
fn parameters_shadowing_frame_and_async_locals_are_escaped() {
    let mut gates =
        crate::read(std::path::Path::new("kotlin/gates"), crate::Caller::Kotlin).unwrap();
    let async_fn = &mut gates.api.async_functions[0].function;
    async_fn.params = vec![
        crate::ir::Param {
            name: "work".into(),
            ty: Type::Int(Int::U64),
        },
        crate::ir::Param {
            name: "work_".into(),
            ty: Type::Int(Int::U64),
        },
    ];
    let files = super::files(&gates).unwrap();
    let bindings = files
        .iter()
        .find_map(|(path, text)| (path == "kotlin/Bindings.kt").then_some(text))
        .unwrap();
    assert!(
        bindings.contains("(`work_`: Long, `work__`: Long)"),
        "{bindings}"
    );

    let names = [
        "work",
        "owner",
        "borrow",
        "read",
        "checkStatus",
        "pin",
        "bufferAddress",
        "scratch",
        "done",
        "require",
        "check",
        "call",
        "asynchronous",
    ];
    let mut slab = crate::read(
        std::path::Path::new("../rattle/slab"),
        crate::Caller::Kotlin,
    )
    .unwrap();
    let func = &mut slab.api.objects[0].methods[0];
    func.params = names
        .iter()
        .map(|name| crate::ir::Param {
            name: (*name).into(),
            ty: Type::Int(Int::U64),
        })
        .collect();
    let files = super::files(&slab).unwrap();
    let bindings = files
        .iter()
        .find_map(|(path, text)| (path == "kotlin/Bindings.kt").then_some(text))
        .unwrap();
    for name in names {
        assert!(
            bindings.contains(&format!("`{name}_`: Long")),
            "expected `{name}_` in generated Kotlin"
        );
    }
}

/// The names that we escape, and those that we reserve only for a library with a poll pair or tasks, compile.
#[test]
#[ignore = "the suite `snek-ffi` runs it in the shell that has kotlinc and COROUTINES"]
fn kotlinc_takes_escaped_and_unreserved_names() {
    use std::path::Path;
    use std::process::Command;

    let coroutines = std::env::var("COROUTINES").expect("COROUTINES env var");
    let root = std::env::temp_dir().join(format!("snek-ffi-kotlin-hygiene-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    let fast = root.join("FastNative.kt");
    std::fs::write(&fast, include_str!("fast.kt")).unwrap();
    let annotations = root.join("annotations.jar");
    let compiled = Command::new("kotlinc")
        .arg(&fast)
        .arg("-d")
        .arg(&annotations)
        .output()
        .expect("kotlinc");
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let classpath = format!("{}:{coroutines}", annotations.display());

    let compile_case = |label: &str, files: &[(&str, &str)]| -> std::result::Result<(), String> {
        let dir = root.join(label);
        std::fs::create_dir_all(&dir).unwrap();
        let mut sources = Vec::new();
        for (name, content) in files {
            let path = dir.join(name);
            std::fs::write(&path, content).unwrap();
            sources.push(path);
        }
        let jar = dir.join("out.jar");
        let output = Command::new("kotlinc")
            .args(["-cp", &classpath])
            .args(&sources)
            .arg("-d")
            .arg(&jar)
            .output()
            .expect("kotlinc");
        if output.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&output.stderr).into_owned())
        }
    };

    // Without a poll pair or tasks, with `Frame` as `SnekFrame` and each name that only those reserve.
    let mut slab = crate::read(Path::new("../rattle/slab"), crate::Caller::Kotlin).unwrap();
    for name in [
        "ReaderPump",
        "ReaderStep",
        "CancellationException",
        "CompletableDeferred",
        "Flow",
        "Throwable",
    ] {
        slab.api.records.push(crate::ir::Record {
            path: vec!["slab".into(), name.into()],
            docs: String::new(),
            fields: vec![crate::ir::Field {
                name: "value".into(),
                docs: String::new(),
                ty: Type::Int(Int::U64),
            }],
            tuple: false,
            methods: Vec::new(),
            opaque: None,
        });
    }
    let slab_files = super::files(&slab).unwrap();
    let slab_bindings = slab_files
        .iter()
        .find_map(|(path, text)| (path == "kotlin/Bindings.kt").then_some(text.as_str()))
        .unwrap();
    compile_case(
        "positive_slab_conditional",
        &[("Bindings.kt", slab_bindings)],
    )
    .unwrap();

    // An async function whose parameters have the names of the frame's members and of our own locals.
    let mut gates = crate::read(Path::new("kotlin/gates"), crate::Caller::Kotlin).unwrap();
    let shadowed = [
        "work",
        "work_",
        "owner",
        "borrow",
        "read",
        "checkStatus",
        "pin",
        "bufferAddress",
        "scratch",
        "done",
        "require",
        "check",
        "call",
        "asynchronous",
    ];
    gates.api.async_functions[0].function.params = shadowed
        .iter()
        .map(|name| crate::ir::Param {
            name: (*name).into(),
            ty: Type::Int(Int::U64),
        })
        .collect();
    let gates_files = super::files(&gates).unwrap();
    let gates_bindings = gates_files
        .iter()
        .find_map(|(path, text)| (path == "kotlin/Bindings.kt").then_some(text.as_str()))
        .unwrap();
    compile_case("positive_gates_params", &[("Bindings.kt", gates_bindings)]).unwrap();

    let _ = std::fs::remove_dir_all(&root);
}
