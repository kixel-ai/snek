use super::*;
use crate::parse::parse;

#[test]
fn canonical_names_distinguish_distinct_and_truncated_types() {
    let program = parse("").expect("empty program");
    let mut a = Types::new(&program);
    let mut b = Types::new(&program);

    // Distinct primitive/const/named types keep readable, distinct canonical keys.
    let u32_a = a.intern(Type::Int(Int::U32));
    let i32_a = a.intern(Type::Int(Int::I32));
    let usize_a = a.intern(Type::Usize);
    let u64_a = a.intern(Type::Int(Int::U64));
    assert_eq!(a.canonical_name(u32_a), "u32");
    assert_eq!(a.canonical_names(&[u32_a, i32_a]), "<u32, i32>");
    assert_ne!(a.canonical_name(usize_a), a.canonical_name(u64_a));

    // Build two deeply nested DAG types whose shared first branch exceeds MAX_NAME, so both
    // truncate to the identical display prefix while differing only in their truncated second arm.
    let mut big_a = a.intern(Type::Named("m::Shared".into(), vec![]));
    for _ in 0..10 {
        big_a = a.intern(Type::Named("m::Pair".into(), vec![big_a, big_a]));
    }
    let leaf_a = a.intern(Type::Named("m::LeafA".into(), vec![]));
    let leaf_b = a.intern(Type::Named("m::LeafB".into(), vec![]));
    let left_a = a.intern(Type::Named("m::Pair".into(), vec![big_a, leaf_a]));
    let right_a = a.intern(Type::Named("m::Pair".into(), vec![big_a, leaf_b]));
    assert_eq!(
        a.name(left_a),
        a.name(right_a),
        "display names must truncate identically"
    );
    let key_left_a = a.canonical_name(left_a);
    let key_right_a = a.canonical_name(right_a);
    assert!(key_left_a.contains('#'), "{key_left_a}");
    assert!(key_right_a.contains('#'), "{key_right_a}");
    assert_ne!(key_left_a, key_right_a);
    assert_ne!(a.canonical_names(&[left_a]), a.canonical_names(&[right_a]));

    // Intern in a different discovery order (shifting Id indices) and confirm the key is identical.
    let _noise = b.intern(Type::Named("m::Unrelated".into(), vec![]));
    let _noise2 = b.intern(Type::Const(99));
    let mut big_b = b.intern(Type::Named("m::Shared".into(), vec![]));
    for _ in 0..10 {
        big_b = b.intern(Type::Named("m::Pair".into(), vec![big_b, big_b]));
    }
    let leaf_a_b = b.intern(Type::Named("m::LeafA".into(), vec![]));
    let left_b = b.intern(Type::Named("m::Pair".into(), vec![big_b, leaf_a_b]));
    assert_ne!(left_a, left_b, "Id indices must differ");
    assert_eq!(key_left_a, b.canonical_name(left_b));
    assert_eq!(a.canonical_names(&[left_a]), b.canonical_names(&[left_b]));
}
