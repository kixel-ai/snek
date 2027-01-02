//! Line maps and the second set of functions compiled for AVX2. Sharing is decided on the lowered program.

use crate::map::Map;
use crate::types::Result;
use rattle_lower::mono::Item;
use std::collections::{BTreeSet, HashMap, HashSet};

/// Before what only targets of one pointer size have.
const NARROW: &str = "#[cfg(target_pointer_width = \"32\")]\n";
const WIDE: &str = "#[cfg(target_pointer_width = \"64\")]\n";

/// What every function of the second copy has, or a caller into which it is inlined.
const AVX2: &str = "#[target_feature(enable = \"avx2,fma\")]\n";
pub const INLINE_ALWAYS: &str = "#[inline(always)]\n";

/// The build for which there are two sets, as in `simd.rs`.
macro_rules! two_sets {
    () => {
        r#"all(target_arch = "x86_64", target_feature = "sse2", not(all(target_feature = "avx2", target_feature = "fma")), not(mir2rs_scalar))"#
    };
}

/// By which the library calls a function that has a copy, and the start of the module with the copies.
const PICK: &str = concat!(
    "#[cfg(",
    two_sets!(),
    ")]
macro_rules! pick {
($function:ident($($argument:expr),*)) => {
// The copy also asks that the CPU has both.
if $crate::simd::choice::has_avx2() { $crate::mir::avx2::entry::$function($($argument),*) } else { $crate::mir::$function($($argument),*) }
};
}
#[cfg(not(",
    two_sets!(),
    "))]
macro_rules! pick {
($function:ident($($argument:expr),*)) => { $crate::mir::$function($($argument),*) };
}
pub(crate) use pick;
#[cfg(",
    two_sets!(),
    ")]
pub mod avx2 {
use super::*;
// SAFETY: only the functions here use it, which nobody may call where the CPU lacks AVX2.
const SET: simd::Avx2 = unsafe { simd::Avx2::new() };
"
);

/// By which `pick!` enters the copies: each copy, or for one that other copies inline, a function that only calls it. What it has of
/// its own hides the one that it would get of them.
const ENTRY: &str = "\
pub mod entry {
pub use super::*;
";

#[derive(Default)]
pub struct Written {
    pub text: String,
    /// Where the ordinary body calls through `pick!` but a copy calls directly.
    pub picked: Option<(String, Vec<Option<usize>>)>,
    pub attributes: String,
    /// For a dispatch entry that is always inlined: a function of the same name that only calls it, from a module below.
    pub forward: Option<String>,
    pub alias: Option<(Item, String, String)>,
    pub paths: Vec<String>,
    pub lines: Vec<Option<usize>>,
    pub calls: Vec<Item>,
}

/// Target maximum inline submodules inside `mir.rs`, matching rustc's default 16 CGUs.
const MAX_SUBMODULES: usize = 16;
/// Minimum source lines per submodule before partitioning `mir.rs`. Small crates stay flat.
const MIN_LINES_PER_SUBMODULE: usize = 4_000;

/// Calls are edges between the emitted items. Taking an address never adds an edge.
pub fn write(
    check: String,
    definitions: Vec<Written>,
    items: Vec<(Item, Written)>,
    roots: BTreeSet<Item>,
    entries: BTreeSet<Item>,
    addressed: BTreeSet<Item>,
) -> Result<(String, Map)> {
    let mut output = Output {
        line: check.lines().count() + 1,
        text: check,
        map: Map::default(),
    };
    for it in &definitions {
        output.add(it, &it.attributes, &it.text, &it.lines);
    }
    // Fusion can replace a call with a vector operation. Only keep bodies that the Rust code still uses.
    let found: HashMap<_, _> = items.iter().map(|(id, it)| (*id, it)).collect();
    let live = reachable(&found, &roots, true)?;
    let mut data_items = Vec::new();
    let mut code_items = Vec::new();
    for (id, it) in &items {
        if !live.contains(id) {
            continue;
        }
        match id {
            Item::Static(_) | Item::ThreadLocal(_) => data_items.push((id, it)),
            Item::Function(_) | Item::Dispatch(_) => code_items.push((id, it)),
        }
    }
    for (_, it) in data_items {
        output.add(it, &it.attributes, &it.text, &it.lines);
    }
    let total_lines: usize = code_items
        .iter()
        .map(|(_, it)| it.text.lines().count().max(1))
        .sum();
    let submodule_count = (total_lines / MIN_LINES_PER_SUBMODULE).min(MAX_SUBMODULES);
    if submodule_count <= 1 {
        for (_, it) in &code_items {
            if let Some((_, first, own)) = &it.alias {
                output.push(&format!("{NARROW}pub use self::{first} as {own};\n{WIDE}"));
            }
            match &it.picked {
                Some((text, lines)) => output.add(it, &it.attributes, text, lines),
                None => output.add(it, &it.attributes, &it.text, &it.lines),
            }
        }
    } else {
        let prefix = submodule_prefix(&definitions, &code_items);
        let partitions = partition_contiguous(&code_items, total_lines, submodule_count);
        for (index, slice) in partitions.into_iter().enumerate() {
            output.push(&format!("mod {prefix}{index} {{\nuse super::*;\n"));
            for (_, it) in slice {
                if it.alias.is_some() {
                    output.push(WIDE);
                }
                match &it.picked {
                    Some((text, lines)) => output.add(it, &it.attributes, text, lines),
                    None => output.add(it, &it.attributes, &it.text, &it.lines),
                }
            }
            output.push(&format!("}}\npub use {prefix}{index}::*;\n"));
        }
        for (_, it) in &code_items {
            if let Some((_, first, own)) = &it.alias {
                output.push(&format!("{NARROW}pub use self::{first} as {own};\n"));
            }
        }
    }
    if !entries.is_empty() {
        let chosen = reachable(&found, &entries, false)?;
        let recursive = recursive(&found, &chosen);
        output.push(PICK);
        let called: BTreeSet<_> = chosen.iter().flat_map(|id| &found[id].calls).collect();
        let mut split = Vec::new();
        for (id, it) in &items {
            if !chosen.contains(id) {
                continue;
            }
            // rustc refuses inline(always) beside target_feature. Only helpers guaranteed
            // to inline can inherit the features of every caller.
            let attr = match it.attributes.strip_prefix(INLINE_ALWAYS) {
                Some(rest) if recursive.contains(id) || addressed.contains(id) => {
                    format!("{AVX2}#[inline]\n{rest}")
                }
                Some(_) if !entries.contains(id) => it.attributes.clone(),
                // The copies that call it inline its body, and `pick!` enters by a function with the features.
                Some(rest) if called.contains(id) => {
                    let text = it
                        .forward
                        .as_ref()
                        .ok_or_else(|| format!("no way into the AVX2 copy of {id:?}"))?;
                    split.push((it, format!("{AVX2}{rest}"), text));
                    it.attributes.clone()
                }
                Some(rest) => format!("{AVX2}{rest}"),
                None => format!("{AVX2}{}", it.attributes),
            };
            output.add(it, &attr, &it.text, &it.lines);
        }
        output.push(ENTRY);
        for (it, attributes, text) in split {
            output.add(it, &attributes, text, &[]);
        }
        output.push("}\n");
        output.push("}\n");
    }
    Ok((output.text, output.map))
}

/// Kosaraju's two passes over the post-fusion calls. A component is recursive iff it
/// has more than one member or its only member calls itself.
fn recursive(items: &HashMap<Item, &Written>, chosen: &BTreeSet<Item>) -> HashSet<Item> {
    let mut callers = HashMap::<Item, Vec<Item>>::new();
    let mut order = Vec::new();
    let mut seen = HashSet::new();
    let mut stack = Vec::new();
    for &root in chosen {
        stack.push((root, false));
        while let Some((id, done)) = stack.pop() {
            if done {
                order.push(id);
            } else if seen.insert(id) {
                stack.push((id, true));
                for &callee in &items[&id].calls {
                    callers.entry(callee).or_default().push(id);
                    stack.push((callee, false));
                }
            }
        }
    }
    let mut recursive = HashSet::new();
    for root in order.into_iter().rev() {
        if !seen.remove(&root) {
            continue;
        }
        let mut component = vec![root];
        let mut at = 0;
        while let Some(id) = component.get(at) {
            for &caller in callers.get(id).into_iter().flatten() {
                if seen.remove(&caller) {
                    component.push(caller);
                }
            }
            at += 1;
        }
        if component.len() > 1 || items[&root].calls.contains(&root) {
            recursive.extend(component);
        }
    }
    recursive
}

/// The ordinary set must include both pointer widths. AVX2 copies are only for x86-64.
pub(crate) fn reachable(
    items: &HashMap<Item, &Written>,
    roots: &BTreeSet<Item>,
    include_narrow: bool,
) -> Result<BTreeSet<Item>> {
    let mut seen = BTreeSet::new();
    let mut left: Vec<_> = roots.iter().copied().collect();
    while let Some(id) = left.pop() {
        if !seen.insert(id) {
            continue;
        }
        let it = items
            .get(&id)
            .ok_or_else(|| format!("no Rust body for {id:?}"))?;
        left.extend(&it.calls);
        if include_narrow && let Some((target, ..)) = &it.alias {
            left.push(*target);
        }
    }
    Ok(seen)
}

struct Output {
    line: usize,
    text: String,
    map: Map,
}

impl Output {
    fn push(&mut self, text: &str) {
        self.line += text.matches('\n').count();
        self.text.push_str(text);
    }

    fn add(&mut self, it: &Written, attributes: &str, text: &str, statements: &[Option<usize>]) {
        let first = self.line;
        self.push(attributes);
        if !it.paths.is_empty() {
            let mut lines = vec![None; self.line - first];
            lines.extend(statements);
            lines.resize(self.line - first + text.lines().count(), None);
            for path in &it.paths {
                self.map.add(path, first, &lines);
            }
        }
        debug_assert!(text.ends_with('\n'));
        self.push(text);
    }
}

/// Picks a module name prefix (`m_`, `m__`, ...) that cannot collide with any emitted function name.
fn submodule_prefix(definitions: &[Written], code_items: &[(&Item, &Written)]) -> String {
    let mut prefix = "m_".to_owned();
    let has_collision = |candidate: &str| {
        definitions
            .iter()
            .chain(code_items.iter().map(|(_, it)| *it))
            .any(|it| {
                it.text
                    .lines()
                    .next()
                    .and_then(|line| line.strip_prefix("pub unsafe fn "))
                    .and_then(|rest| rest.split('(').next())
                    .and_then(|name| name.strip_prefix(candidate))
                    .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
            })
    };
    while has_collision(&prefix) {
        prefix.push('_');
    }
    prefix
}

/// Splits ordered code items into at most `count` non-empty contiguous slices with balanced line counts.
fn partition_contiguous<'a>(
    items: &'a [(&'a Item, &'a Written)],
    total_lines: usize,
    count: usize,
) -> Vec<&'a [(&'a Item, &'a Written)]> {
    let count = count.min(items.len()).max(1);
    let mut parts = Vec::with_capacity(count);
    let mut start = 0;
    let mut seen = 0usize;
    for part in 0..count - 1 {
        let target = total_lines.saturating_mul(part + 1) / count;
        let max_end = items.len() - (count - 1 - part);
        let mut end = start;
        while end < max_end {
            let weight = items[end].1.text.lines().count().max(1);
            let next = seen + weight;
            if end > start && next > target && next - target > target.saturating_sub(seen) {
                break;
            }
            seen = next;
            end += 1;
            if seen >= target {
                break;
            }
        }
        parts.push(&items[start..end]);
        start = end;
    }
    if start < items.len() {
        parts.push(&items[start..]);
    }
    parts
}
