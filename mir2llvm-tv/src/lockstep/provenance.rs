//! The bytes of a renewed pointer describe its address only. Preserve the
//! separate permission to dereference it across joins and loop iterations,
//! keeping MIR pointer bases and LLVM origins paired by identity.

use crate::module::Module;
use crate::rope::{Provenance, Rope};
use crate::smt::{self, Question};
use crate::term::{Node, Op, T, Terms};
use crate::walk::{EdgeCheck, LoopWrites, Notes, Part, Slot, State, Step, Validity, Value, Walk};
use rattle_ir::types::{Id, Type};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

fn slots(state: &State, objects: &HashSet<usize>, slots: &mut BTreeSet<Slot>) {
    for &index in objects {
        state.objects[index]
            .bytes
            .collect_pointer_slots(0, &mut |at, len| {
                slots.insert((index, at, len));
            });
    }
}

// A different variant can have a smaller field here. Missing bytes
// cannot supply any provenance. The renewed slot itself must be whole.
fn incoming_with_holes(terms: &mut Terms, bytes: &Rope) -> Step<(T, Option<Provenance>, bool)> {
    let (address, holes) = bytes.whole(terms)?;
    let has_holes = !holes.is_empty();
    let provenance = if !has_holes {
        bytes.provenance(terms, address)
    } else {
        None
    };
    Ok((address, provenance, has_holes))
}

fn incoming(terms: &mut Terms, bytes: &Rope) -> Step<(T, Option<Provenance>)> {
    let (address, provenance, _) = incoming_with_holes(terms, bytes)?;
    Ok((address, provenance))
}

fn mir_incoming(
    terms: &mut Terms,
    state: &State,
    local: usize,
    mir_at: u64,
    len: u64,
) -> Step<Option<Provenance>> {
    match &state.locals[local] {
        Some(Value::Pointer(_, p)) if mir_at == 0 => Ok(*p),
        Some(Value::Bytes(bytes)) => {
            let part = bytes.part(terms, mir_at, len)?;
            Ok(incoming(terms, &part)?.1)
        }
        _ => Ok(None),
    }
}

fn restore(
    terms: &mut Terms,
    state: &mut State,
    (index, at, len): Slot,
    address: T,
    provenance: Option<Provenance>,
) -> Step<()> {
    let bytes = Rc::make_mut(&mut state.objects[index].bytes);
    if bytes.part(terms, at, len)?.is_hole() {
        return Ok(());
    }
    let mut pointer = Rope::new();
    pointer.push_pointer(terms, address, provenance);
    Ok(bytes.write(terms, at, &pointer)?)
}

fn restore_opaque(
    terms: &mut Terms,
    state: &mut State,
    (index, at, len): Slot,
    address: T,
    provenance: Option<Provenance>,
) -> Step<()> {
    let bytes = Rc::make_mut(&mut state.objects[index].bytes);
    if bytes.part(terms, at, len)?.is_hole() {
        return Ok(());
    }
    let mut word = Rope::new();
    word.push_opaque(terms, address, provenance);
    Ok(bytes.write(terms, at, &word)?)
}

fn restore_mir(
    terms: &mut Terms,
    state: &mut State,
    local: usize,
    mir_at: u64,
    len: u64,
    address: T,
    provenance: Option<Provenance>,
) -> Step<()> {
    match &mut state.locals[local] {
        Some(Value::Pointer(it, p)) if mir_at == 0 => {
            debug_assert_eq!(*it, address);
            *p = provenance;
            Ok(())
        }
        Some(Value::Bytes(bytes)) => {
            if bytes.part(terms, mir_at, len)?.is_hole() {
                return Ok(());
            }
            let mut pointer = Rope::new();
            pointer.push_pointer(terms, address, provenance);
            Ok(bytes.write(terms, mir_at, &pointer)?)
        }
        _ => Ok(()),
    }
}

/// All slots and guards must choose the *same* predecessor, even when
/// multiple ways have indistinguishable facts. The last way is the default.
struct Choice {
    take: T,
    holds: T,
}

impl Walk<'_, '_> {
    /// Collect byte ranges of initialized scalar fields and enum tags across
    /// all variants of an aggregate, leaving padding and `MaybeUninit` free.
    /// Per-arm hole checks skip bytes that an inactive variant did not set.
    fn aggregate_leaves(&mut self, ty: Id, offset: u64, out: &mut Vec<(u64, u64)>) -> Step<()> {
        if let Some(scalar) = self.m.scalar(ty) {
            out.push((offset, scalar.bytes));
            return Ok(());
        }
        match self.m.types.get(ty).clone() {
            Type::Array(element, count) if count <= 4 => {
                let size = self.shape(element)?.size;
                if size != 0 {
                    for index in 0..count {
                        self.aggregate_leaves(element, offset + index * size, out)?;
                    }
                }
            }
            Type::Named(path, arguments) => {
                let shape = self.shape(ty)?;
                let (at, len) = shape.tag;
                if len != 0 {
                    out.push((offset + at, len));
                }
                let variants = self.m.types.variants(&path, &arguments)?;
                for (fields, offsets) in variants.iter().zip(&shape.offsets) {
                    for (&field, &field_at) in fields.iter().zip(offsets) {
                        self.aggregate_leaves(field, offset + field_at, out)?;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn paired_slot(
        &mut self,
        pairs: &[(usize, Vec<usize>)],
        (index, at, _): Slot,
    ) -> Step<Option<(usize, u64)>> {
        let Some((local, part)) = pairs
            .iter()
            .find_map(|(local, pair)| pair.iter().position(|&it| it == index).map(|i| (*local, i)))
        else {
            return Ok(None);
        };
        let ty = self.types[local];
        let start = at
            + match self.parts_of(ty)?[part] {
                Part::Leaf(leaf) => leaf.offset,
                Part::Whole(_) => 0,
            };
        Ok(Some((local, start)))
    }

    fn object_slot(
        &mut self,
        pairs: &[(usize, Vec<usize>)],
        local: usize,
        mir_at: u64,
        len: u64,
    ) -> Step<Option<Slot>> {
        let Some((_, pair)) = pairs.iter().find(|(it, _)| *it == local) else {
            return Ok(None);
        };
        let parts = self.parts_of(self.types[local])?;
        for (part, &index) in parts.iter().zip(pair) {
            let (start, size) = match part {
                Part::Leaf(leaf) => (leaf.offset, leaf.bytes()),
                Part::Whole(size) => (0, *size),
            };
            if start <= mir_at && mir_at + len <= start + size {
                return Ok(Some((index, mir_at - start, len)));
            }
        }
        Ok(None)
    }

    pub(super) fn join_pointers(
        &mut self,
        state: &mut State,
        ways: &[State],
        objects: &HashSet<usize>,
        locals: &BTreeSet<usize>,
        pairs: &[(usize, Vec<usize>)],
    ) -> Step<()> {
        let mut tracked_objects = BTreeSet::new();
        let mut opaque_objects = BTreeSet::new();
        for way in ways {
            slots(way, objects, &mut tracked_objects);
            for &index in objects {
                opaque_objects.extend(
                    way.objects[index]
                        .bytes
                        .opaque_slots()
                        .map(|(at, len)| (index, at, len)),
                );
            }
        }
        let mut candidate_locals: BTreeSet<usize> = locals.clone();
        candidate_locals.extend(pairs.iter().map(|(local, _)| *local));
        let word = self.m.llvm.target.pointer_bytes();
        let mut tracked_locals: BTreeMap<usize, BTreeSet<(u64, u64)>> = BTreeMap::new();
        for &local in &candidate_locals {
            for way in ways {
                match &way.locals[local] {
                    Some(Value::Pointer(..)) => {
                        tracked_locals.entry(local).or_default().insert((0, word));
                    }
                    Some(Value::Bytes(bytes)) => {
                        bytes.collect_pointer_slots(0, &mut |at, len| {
                            tracked_locals.entry(local).or_default().insert((at, len));
                        });
                    }
                    _ => {}
                }
            }
            // Include every type-declared pointer offset of renewed locals so
            // opaque slices, selected slices, and integer-punned LLVM slots are
            // always joined on both sides instead of falling through.
            if state.locals[local].is_some() {
                for at in self.m.pointer_offsets(self.types[local])? {
                    tracked_locals.entry(local).or_default().insert((at, word));
                }
            }
        }
        // Keep LLVM object slots and paired MIR local slots in lockstep.
        let initial_objects: Vec<Slot> = tracked_objects.iter().copied().collect();
        for slot in initial_objects {
            if let Some((local, mir_at)) = self.paired_slot(pairs, slot)? {
                tracked_locals
                    .entry(local)
                    .or_default()
                    .insert((mir_at, slot.2));
            }
        }
        for (&local, mir_slots) in &tracked_locals {
            for &(mir_at, len) in mir_slots {
                if let Some(slot) = self.object_slot(pairs, local, mir_at, len)? {
                    tracked_objects.insert(slot);
                }
            }
        }
        opaque_objects.retain(|slot| !tracked_objects.contains(slot));
        // Learning must propagate metadata too. The body can copy a joined
        // pointer into another slot before the back edge.
        if tracked_objects.is_empty() && opaque_objects.is_empty() && tracked_locals.is_empty() {
            return Ok(());
        }
        // Relate enum discriminants and initialized scalar leaves (such as a
        // slice's sibling length) to the selected predecessor, never padding or holes.
        let mut fields = Vec::new();
        for &local in &candidate_locals {
            if let Some(Value::Bytes(bytes)) = state.locals[local].clone() {
                let mut leaves = Vec::new();
                self.aggregate_leaves(self.types[local], 0, &mut leaves)?;
                leaves.sort_unstable();
                leaves.dedup();
                let terms = &mut self.m.terms;
                for (at, len) in leaves {
                    let (value, holes) = bytes.part(terms, at, len)?.whole(terms)?;
                    if holes.is_empty() {
                        fields.push((local, at, len, value));
                    }
                }
            }
        }
        let terms = &mut self.m.terms;
        let mut choices = Vec::new();
        for (i, way) in ways.iter().enumerate() {
            let take = if i + 1 == ways.len() {
                terms.bit(true)
            } else {
                terms.variable(1)
            };
            let mut holds = terms.bit(true);
            for &fact in &way.facts {
                if !state.known.contains(&fact) {
                    holds = terms.and(holds, fact);
                }
            }
            for &local in &candidate_locals {
                let pair = match (&state.locals[local], &way.locals[local]) {
                    (Some(Value::Scalar(new)), Some(Value::Scalar(old)))
                    | (Some(Value::Pointer(new, _)), Some(Value::Pointer(old, _))) => {
                        Some((*new, *old))
                    }
                    _ => None,
                };
                if let Some((new, old)) = pair {
                    let same = terms.equal(new, old);
                    holds = terms.and(holds, same);
                }
            }
            for &(local, at, len, new) in &fields {
                if let Some(Value::Bytes(bytes)) = &way.locals[local] {
                    let part = bytes.part(terms, at, len)?;
                    if !part.is_hole() {
                        let (old, holes) = part.whole(terms)?;
                        if holes.is_empty() {
                            let same = terms.equal(new, old);
                            holds = terms.and(holds, same);
                        }
                    }
                }
            }
            choices.push(Choice { take, holds });
        }
        for slot @ (index, at, len) in tracked_objects {
            let (new, _) = state.objects[index].bytes.pointer_at(terms, at, len)?;
            let mut provenance = None;
            for (way, choice) in ways.iter().zip(&mut choices).rev() {
                let bytes = way.objects[index].bytes.part(terms, at, len)?;
                let (old, incoming) = incoming(terms, &bytes)?;
                if !bytes.is_hole() {
                    let same = terms.equal(new, old);
                    choice.holds = terms.and(choice.holds, same);
                }
                provenance = Provenance::pick(terms, choice.take, incoming, provenance);
            }
            restore(terms, state, slot, new, provenance)?;
        }
        for slot @ (index, at, len) in opaque_objects {
            let (new, _) = state.objects[index].bytes.pointer_at(terms, at, len)?;
            let mut provenance = None;
            for (way, choice) in ways.iter().zip(&mut choices).rev() {
                let bytes = way.objects[index].bytes.part(terms, at, len)?;
                let (old, incoming) = incoming(terms, &bytes)?;
                if !bytes.is_hole() {
                    let same = terms.equal(new, old);
                    choice.holds = terms.and(choice.holds, same);
                }
                provenance = Provenance::pick(terms, choice.take, incoming, provenance);
            }
            restore_opaque(terms, state, slot, new, provenance)?;
        }
        for (local, mir_slots) in tracked_locals {
            match state.locals[local].clone() {
                Some(Value::Pointer(new, _)) => {
                    let mut provenance = None;
                    for (way, choice) in ways.iter().zip(&mut choices).rev() {
                        let incoming = match &way.locals[local] {
                            Some(Value::Pointer(old, p)) => {
                                let same = terms.equal(new, *old);
                                choice.holds = terms.and(choice.holds, same);
                                *p
                            }
                            _ => None,
                        };
                        provenance = Provenance::pick(terms, choice.take, incoming, provenance);
                    }
                    state.locals[local] = Some(Value::Pointer(new, provenance));
                }
                Some(Value::Bytes(new_bytes)) => {
                    for (at, len) in mir_slots {
                        let (new, _) = new_bytes.pointer_at(terms, at, len)?;
                        let mut provenance = None;
                        for (way, choice) in ways.iter().zip(&mut choices).rev() {
                            let incoming = match &way.locals[local] {
                                Some(Value::Bytes(bytes)) => {
                                    let part = bytes.part(terms, at, len)?;
                                    let (old, p) = incoming(terms, &part)?;
                                    if !part.is_hole() {
                                        let same = terms.equal(new, old);
                                        choice.holds = terms.and(choice.holds, same);
                                    }
                                    p
                                }
                                _ => None,
                            };
                            provenance = Provenance::pick(terms, choice.take, incoming, provenance);
                        }
                        restore_mir(terms, state, local, at, len, new, provenance)?;
                    }
                }
                _ => {}
            }
        }
        let mut relation = terms.bit(false);
        for choice in choices.into_iter().rev() {
            relation = terms.pick(choice.take, choice.holds, relation);
        }
        self.given(state, relation)
    }
}

/// Recursive predicate for whether a pointer slot within an aggregate is active.
/// Covers arbitrary nesting of structs, arrays, `MaybeUninit`, explicitly tagged
/// enums, and niche (`untagged`) enums.
#[derive(Clone)]
enum PayloadCond {
    Always,
    Never,
    Switch {
        tag: (u64, u64),
        /// `(tag_value, inner)` for tagged/guest variants that hold a pointer at this slot.
        tagged: Vec<(u128, PayloadCond)>,
        /// `(all_guest_tags, inner)` for a niche enum's untagged host variant.
        host: Option<(Vec<u128>, Box<PayloadCond>)>,
    },
}

impl PayloadCond {
    /// Returns `Ok(None)` if an active tag byte is a hole (uninitialized),
    /// short-circuiting inner enum tags when an outer guard is already `false`.
    fn eval(&self, terms: &mut Terms, bytes: &Rope) -> Step<Option<T>> {
        match self {
            PayloadCond::Always => Ok(Some(terms.bit(true))),
            PayloadCond::Never => Ok(Some(terms.bit(false))),
            PayloadCond::Switch {
                tag: (at, len),
                tagged,
                host,
            } => {
                let (tag, holes) = bytes.part(terms, *at, *len)?.whole(terms)?;
                if !holes.is_empty() {
                    return Ok(None);
                }
                let mut active = terms.bit(false);
                for (number, inner) in tagged {
                    let value = terms.constant(*number, terms.width(tag));
                    let matches = terms.equal(tag, value);
                    if !terms.is_false(matches) {
                        let Some(inner_active) = inner.eval(terms, bytes)? else {
                            return Ok(None);
                        };
                        let branch = terms.and(matches, inner_active);
                        active = terms.or(active, branch);
                    }
                }
                if let Some((guests, inner)) = host {
                    let mut is_host = terms.bit(true);
                    for &guest in guests {
                        let value = terms.constant(guest, terms.width(tag));
                        let same = terms.equal(tag, value);
                        let other = terms.not(same);
                        is_host = terms.and(is_host, other);
                    }
                    if !terms.is_false(is_host) {
                        let Some(inner_active) = inner.eval(terms, bytes)? else {
                            return Ok(None);
                        };
                        let branch = terms.and(is_host, inner_active);
                        active = terms.or(active, branch);
                    }
                }
                Ok(Some(active))
            }
        }
    }
}

/// An enum payload only needs permission on variants containing a pointer in the slot.
/// Re-evaluate the tag in each incoming state, including the back edge.
#[derive(Clone)]
struct Payload {
    local: usize,
    cond: PayloadCond,
}

impl Payload {
    /// Returns `Ok(None)` when the local is unset or an active tag byte is a hole.
    fn active(&self, terms: &mut Terms, state: &State) -> Step<Option<T>> {
        let Some(Value::Bytes(bytes)) = &state.locals[self.local] else {
            return Ok(None);
        };
        self.cond.eval(terms, bytes)
    }
}

#[derive(Clone, Default)]
struct Invariant {
    payload: Option<Payload>,
    validity: Validity,
    /// Fixed origin for unpaired LLVM-only slots; paired slots use their
    /// renewed header address as base and match LLVM against MIR by identity.
    base: Option<T>,
    paired: Option<(usize, u64)>,
}

fn nonzero_term(terms: &mut Terms, address: T) -> T {
    let zero = terms.constant(0, terms.width(address));
    let null = terms.equal(address, zero);
    terms.not(null)
}

impl Invariant {
    /// Provenance granted at the loop header. Fails closed (`None`) if a
    /// tag-guarded invariant cannot read an initialized tag at the header.
    fn at_header(&self, terms: &mut Terms, state: &State, address: T) -> Step<Option<Provenance>> {
        let active = match &self.payload {
            Some(payload) => payload.active(terms, state)?,
            None => None,
        };
        let valid = match self.validity {
            Validity::Always => terms.bit(true),
            Validity::UnderTagOrNonzero => {
                let Some(a) = active else {
                    return Ok(None);
                };
                let nz = nonzero_term(terms, address);
                terms.or(a, nz)
            }
            Validity::UnderTag => {
                let Some(a) = active else {
                    return Ok(None);
                };
                a
            }
            Validity::Nonzero => nonzero_term(terms, address),
            Validity::UnderTagNonzero => {
                let Some(a) = active else {
                    return Ok(None);
                };
                let nz = nonzero_term(terms, address);
                terms.and(a, nz)
            }
            Validity::Never => return Ok(None),
        };
        Ok(Some(Provenance {
            origin: self.base.unwrap_or(address),
            valid,
        }))
    }

    /// Required validity predicate on an incoming loop edge (entry or back edge).
    /// Fails closed by treating an uninitialized (hole) active tag as `true`.
    fn at_edge(&self, terms: &mut Terms, state: &State, address: T) -> Step<Option<Provenance>> {
        let active = match &self.payload {
            Some(payload) => payload.active(terms, state)?,
            None => None,
        };
        let valid = match self.validity {
            Validity::Always => terms.bit(true),
            Validity::UnderTagOrNonzero => match active {
                Some(a) => {
                    let nz = nonzero_term(terms, address);
                    terms.or(a, nz)
                }
                None => terms.bit(true),
            },
            Validity::UnderTag => active.unwrap_or_else(|| terms.bit(true)),
            Validity::Nonzero => nonzero_term(terms, address),
            Validity::UnderTagNonzero => {
                let nz = nonzero_term(terms, address);
                match active {
                    Some(a) => terms.and(a, nz),
                    None => nz,
                }
            }
            Validity::Never => return Ok(None),
        };
        Ok(Some(Provenance {
            origin: self.base.unwrap_or(address),
            valid,
        }))
    }
}

fn implies_syntactic(terms: &Terms, req: T, has_origin: T) -> bool {
    if req == has_origin {
        return true;
    }
    if let Node::Binary(Op::And, a, b) = *terms.node(req) {
        return implies_syntactic(terms, a, has_origin) || implies_syntactic(terms, b, has_origin);
    }
    if let Node::Binary(Op::Or, a, b) = *terms.node(has_origin) {
        return implies_syntactic(terms, req, a) || implies_syntactic(terms, req, b);
    }
    false
}

fn decide_edge(
    terms: &mut Terms,
    state: &State,
    cache: &HashMap<String, bool>,
    req: T,
    has_origin: T,
) -> Result<bool, Question> {
    if terms.is_false(req)
        || terms.is_true(has_origin)
        || state.known.contains(&has_origin)
        || implies_syntactic(terms, req, has_origin)
    {
        return Ok(true);
    }
    let not_req = terms.not(req);
    if state.known.contains(&not_req) {
        return Ok(true);
    }
    let goal = terms.or(not_req, has_origin);
    if terms.is_true(goal) || state.known.contains(&goal) {
        return Ok(true);
    }
    if terms.is_false(goal) {
        return Ok(false);
    }
    let question = smt::question(terms, &state.facts, goal);
    if let Some(&proved) = cache.get(&question.text) {
        return Ok(proved);
    }
    Err(question)
}

fn edge_has_origin(
    terms: &mut Terms,
    state: &State,
    (_, _, len): Slot,
    invariant: &Invariant,
    address: T,
    llvm_incoming: Option<Provenance>,
) -> Step<T> {
    if let Some((local, mir_at)) = invariant.paired {
        let mir_incoming = mir_incoming(terms, state, local, mir_at, len)?;
        Ok(match (mir_incoming, llvm_incoming) {
            (Some(mp), Some(lp)) => {
                let same = terms.origin_matches(mp.origin, lp.origin);
                let valid = terms.and(mp.valid, lp.valid);
                terms.and(valid, same)
            }
            _ => terms.bit(false),
        })
    } else {
        let origin = invariant.base.unwrap_or(address);
        Ok(match llvm_incoming {
            Some(lp) => {
                let same = terms.origin_matches(origin, lp.origin);
                terms.and(lp.valid, same)
            }
            None => terms.bit(false),
        })
    }
}

fn best_validity(
    has_payload: bool,
    cur: Validity,
    ok_always: bool,
    ok_tag: bool,
    ok_nz: bool,
    ok_tag_nz: bool,
) -> Validity {
    let best = if !has_payload {
        if ok_always {
            Validity::Always
        } else if ok_nz {
            Validity::Nonzero
        } else {
            Validity::Never
        }
    } else if ok_always {
        Validity::Always
    } else if ok_tag && ok_nz {
        Validity::UnderTagOrNonzero
    } else if ok_tag {
        Validity::UnderTag
    } else if ok_nz {
        Validity::Nonzero
    } else if ok_tag_nz {
        Validity::UnderTagNonzero
    } else {
        Validity::Never
    };
    cur.meet(best)
}

/// Settle deferred non-trivial edge checks from a learning pass and weaken refuted slots.
/// Returns `true` if any slot's invariant weakened.
pub(super) fn resolve_invariants(
    m: &mut Module<'_>,
    notes: &mut Notes,
    pending: Vec<EdgeCheck>,
) -> Step<bool> {
    if pending.is_empty() {
        return Ok(false);
    }
    let mut seen: HashSet<String> = HashSet::new();
    let mut unique: Vec<Question> = Vec::new();
    let mut queue = |res: &Result<bool, Question>| {
        if let Err(q) = res
            && !m.learning_cache.contains_key(&q.text)
            && seen.insert(q.text.clone())
        {
            unique.push(q.clone());
        }
    };
    for check in &pending {
        queue(&check.always);
        queue(&check.under_tag);
        queue(&check.nonzero);
        queue(&check.under_tag_nonzero);
    }
    if !unique.is_empty() {
        let answers = smt::check(&unique, 5)?;
        for (q, answer) in unique.into_iter().zip(answers) {
            if let Some(proved) = answer {
                m.learning_cache.insert(q.text, proved);
            }
        }
    }
    // Treat an unanswered/timed-out learning query as non-refuted so `verdict::settle`
    // (racing both solvers) decides the final obligation and reports `Timeout` instead of `Failed`.
    let lookup = |res: Result<bool, Question>, cache: &HashMap<String, bool>| match res {
        Ok(b) => b,
        Err(q) => cache.get(&q.text).copied().unwrap_or(true),
    };
    let mut weakened = false;
    for check in pending {
        let ok_always = lookup(check.always, &m.learning_cache);
        let ok_tag = lookup(check.under_tag, &m.learning_cache);
        let ok_nz = lookup(check.nonzero, &m.learning_cache);
        let ok_tag_nz = lookup(check.under_tag_nonzero, &m.learning_cache);
        let next = best_validity(
            check.has_payload,
            check.current,
            ok_always,
            ok_tag,
            ok_nz,
            ok_tag_nz,
        );
        let written = notes.loops.entry(check.label).or_default();
        let slot_inv = written
            .invariants
            .entry(check.slot)
            .or_insert(Validity::Always);
        let after = slot_inv.meet(next);
        if after != *slot_inv {
            *slot_inv = after;
            weakened = true;
        }
    }
    Ok(weakened)
}

#[derive(Clone)]
pub(super) struct Header {
    objects: HashSet<usize>,
    pairs: Vec<(usize, Vec<usize>)>,
    pointers: BTreeMap<Slot, Invariant>,
}

impl Walk<'_, '_> {
    fn variant_payload_cond(
        &mut self,
        ty: Id,
        variant: usize,
        base: u64,
        start: u64,
    ) -> Step<PayloadCond> {
        let count = self.shape(ty)?.offsets[variant].len();
        for field in 0..count {
            let (field_ty, offset) = self.field(ty, variant, field)?;
            let field_base = base + offset;
            let field_size = self.shape(field_ty)?.size;
            if field_base <= start && start < field_base + field_size {
                return self.find_payload_cond(field_ty, field_base, start);
            }
        }
        Ok(PayloadCond::Never)
    }

    /// Build the exact active-variant predicate for a pointer slot at `start`,
    /// descending through structs, arrays, `MaybeUninit`, tagged enums, and niche enums.
    fn find_payload_cond(&mut self, ty: Id, base: u64, start: u64) -> Step<PayloadCond> {
        match self.m.types.get(ty).clone() {
            Type::RawPointer | Type::NonNull => {
                return Ok(if base == start {
                    PayloadCond::Always
                } else {
                    PayloadCond::Never
                });
            }
            Type::MaybeUninit(inner) => return self.find_payload_cond(inner, base, start),
            Type::Array(element, count) => {
                let size = self.shape(element)?.size;
                if size > 0 && start >= base {
                    let index = (start - base) / size;
                    if index < count {
                        return self.find_payload_cond(element, base + index * size, start);
                    }
                }
                return Ok(PayloadCond::Never);
            }
            Type::Named(..) => {}
            _ => return Ok(PayloadCond::Never),
        }
        let shape = self.shape(ty)?;
        if shape.tag.1 == 0 {
            let Some(only) = shape.untagged else {
                return Ok(PayloadCond::Never);
            };
            return self.variant_payload_cond(ty, only, base, start);
        }
        let tag = (base + shape.tag.0, shape.tag.1);
        let tagged_variants: Vec<(usize, u128)> = shape.tagged().collect();
        let all_guests: Vec<u128> = tagged_variants.iter().map(|&(_, n)| n).collect();
        let mut tagged = Vec::new();
        for (variant, number) in tagged_variants {
            let inner = self.variant_payload_cond(ty, variant, base, start)?;
            if !matches!(inner, PayloadCond::Never) {
                tagged.push((number, inner));
            }
        }
        let host = if let Some(host_variant) = shape.untagged {
            let inner = self.variant_payload_cond(ty, host_variant, base, start)?;
            if !matches!(inner, PayloadCond::Never) {
                Some((all_guests, Box::new(inner)))
            } else {
                None
            }
        } else {
            None
        };
        if tagged.is_empty() && host.is_none() {
            return Ok(PayloadCond::Never);
        }
        Ok(PayloadCond::Switch { tag, tagged, host })
    }

    fn payload(
        &mut self,
        pairs: &[(usize, Vec<usize>)],
        (index, at, len): Slot,
    ) -> Step<Option<Payload>> {
        let Some((local, start)) = self.paired_slot(pairs, (index, at, len))? else {
            return Ok(None);
        };
        let word = self.m.llvm.target.pointer_bytes();
        if len != word {
            return Ok(None);
        }
        let cond = self.find_payload_cond(self.types[local], 0, start)?;
        Ok(match cond {
            PayloadCond::Switch { .. } => Some(Payload { local, cond }),
            PayloadCond::Always | PayloadCond::Never => None,
        })
    }

    pub(super) fn loop_pointers(
        &mut self,
        state: &mut State,
        entry: &State,
        label: &str,
        objects: HashSet<usize>,
        written: &LoopWrites,
        pairs: &[(usize, Vec<usize>)],
    ) -> Step<Header> {
        let mut header = Header {
            objects,
            pairs: pairs.to_vec(),
            pointers: BTreeMap::new(),
        };
        let mut tracked = BTreeSet::new();
        slots(entry, &header.objects, &mut tracked);
        tracked.extend(
            written
                .pointers
                .iter()
                .filter(|slot| header.objects.contains(&slot.0)),
        );
        // Also track every type-declared pointer slot of renewed paired locals so
        // integer-punned (`Piece::Term`), `memset` (`Piece::Fill`), and opaque-slice
        // (`Piece::Slice`/`Piece::Opaque`) slots are always checked on entry and back edges.
        let word = self.m.llvm.target.pointer_bytes();
        for &(local, _) in pairs {
            if state.locals[local].is_some() {
                for at in self.m.pointer_offsets(self.types[local])? {
                    if let Some(slot) = self.object_slot(pairs, local, at, word)? {
                        tracked.insert(slot);
                    }
                }
            }
        }
        for slot @ (index, at, len) in tracked {
            let paired = self.paired_slot(pairs, slot)?;
            let payload = self.payload(pairs, slot)?;
            let base = if paired.is_some() {
                None
            } else {
                let bytes = entry.objects[index]
                    .bytes
                    .part(&mut self.m.terms, at, len)?;
                incoming(&mut self.m.terms, &bytes)?.1.map(|p| p.origin)
            };
            // Start every carried slot at `Always` (top of the lattice) and weaken it
            // when an entry or back edge refutes it. Once `carried` has been collected
            // (`written.seen`), give non-carried scratch slots no header permission.
            let validity = if (!self.is_learning || written.seen) && !written.is_carried(slot) {
                Validity::Never
            } else {
                let candidate = written
                    .invariants
                    .get(&slot)
                    .copied()
                    .unwrap_or(Validity::Always);
                if payload.is_none() {
                    candidate.without_payload()
                } else {
                    candidate
                }
            };
            header.pointers.insert(
                slot,
                Invariant {
                    validity,
                    base,
                    payload,
                    paired,
                },
            );
        }
        if self.is_learning {
            // Test entry against the current lattice candidates; apply any immediate
            // syntactic weakening before restoring the header state so the body sees it right away.
            self.note_loop_edge(entry, label, &header, true)?;
            if let Some(learned) = self.notes.loops.get(label) {
                for (slot, invariant) in &mut header.pointers {
                    if let Some(&v) = learned.invariants.get(slot) {
                        invariant.validity = if invariant.payload.is_none() {
                            v.without_payload()
                        } else {
                            v
                        };
                    }
                }
            }
        }
        for (&slot @ (index, at, len), invariant) in &header.pointers {
            let terms = &mut self.m.terms;
            let (new, _) = state.objects[index].bytes.pointer_at(terms, at, len)?;
            let provenance = invariant.at_header(terms, state, new)?;
            restore(terms, state, slot, new, provenance)?;
            if let Some((local, mir_at)) = invariant.paired {
                restore_mir(terms, state, local, mir_at, len, new, provenance)?;
            }
        }
        self.check_pointers(entry, &header, "on entry")?;
        Ok(header)
    }

    /// Record pointer slots reaching `label` and weaken any header invariant that this
    /// edge (entry or back edge) refutes, batching non-trivial checks for SMT resolution.
    pub(super) fn note_loop_edge(
        &mut self,
        state: &State,
        label: &str,
        header: &Header,
        is_entry: bool,
    ) -> Step<()> {
        let mut new_pointers = Vec::new();
        for &index in &header.objects {
            let Some(object) = state.objects.get(index) else {
                continue;
            };
            object.bytes.collect_pointer_slots(0, &mut |at, len| {
                new_pointers.push((index, at, len));
            });
        }
        let seen = self.notes.loops.get(label).is_some_and(|w| w.seen);
        let mut immediate: Vec<(Slot, Validity)> = Vec::new();
        for (&slot @ (index, at, len), invariant) in &header.pointers {
            let cur = invariant.validity;
            if cur == Validity::Never || !seen {
                continue;
            }
            let Some(object) = state.objects.get(index) else {
                continue;
            };
            let has_payload = invariant.payload.is_some();
            let terms = &mut self.m.terms;
            let bytes = object.bytes.part(terms, at, len)?;
            let (address, llvm_incoming, has_holes) = incoming_with_holes(terms, &bytes)?;
            let has_origin =
                edge_has_origin(terms, state, slot, invariant, address, llvm_incoming)?;
            let active = match &invariant.payload {
                Some(payload) => payload.active(terms, state)?,
                None => None,
            };
            let active_req = active.unwrap_or_else(|| terms.bit(true));
            let nz_req = nonzero_term(terms, address);
            let true_req = terms.bit(true);
            let cache = &self.m.learning_cache;

            let decide_always =
                |terms: &mut Terms| decide_edge(terms, state, cache, true_req, has_origin);
            let decide_tag = |terms: &mut Terms| {
                if !has_payload {
                    Ok(false)
                } else {
                    decide_edge(terms, state, cache, active_req, has_origin)
                }
            };
            let decide_nz = |terms: &mut Terms| {
                if has_holes && terms.is_false(has_origin) {
                    Ok(false)
                } else {
                    decide_edge(terms, state, cache, nz_req, has_origin)
                }
            };
            let decide_tag_nz = |terms: &mut Terms| {
                if !has_payload {
                    Ok(false)
                } else if has_holes && terms.is_false(has_origin) {
                    decide_edge(terms, state, cache, active_req, has_origin)
                } else {
                    let req = terms.and(active_req, nz_req);
                    decide_edge(terms, state, cache, req, has_origin)
                }
            };

            // Fast path: check only what `cur` needs first; skip lower candidates if `cur` already holds.
            let (always, under_tag, nonzero, under_tag_nonzero) = match cur {
                Validity::Always => {
                    let always = decide_always(terms);
                    if matches!(always, Ok(true)) {
                        continue;
                    }
                    let under_tag = decide_tag(terms);
                    let nonzero = decide_nz(terms);
                    let under_tag_nonzero =
                        if matches!(under_tag, Ok(true)) || matches!(nonzero, Ok(true)) {
                            Ok(true)
                        } else {
                            decide_tag_nz(terms)
                        };
                    (always, under_tag, nonzero, under_tag_nonzero)
                }
                Validity::UnderTagOrNonzero => {
                    let under_tag = decide_tag(terms);
                    let nonzero = decide_nz(terms);
                    if matches!(under_tag, Ok(true)) && matches!(nonzero, Ok(true)) {
                        continue;
                    }
                    let under_tag_nonzero =
                        if matches!(under_tag, Ok(true)) || matches!(nonzero, Ok(true)) {
                            Ok(true)
                        } else {
                            decide_tag_nz(terms)
                        };
                    (Ok(false), under_tag, nonzero, under_tag_nonzero)
                }
                Validity::UnderTag => {
                    let under_tag = decide_tag(terms);
                    if matches!(under_tag, Ok(true)) {
                        continue;
                    }
                    let under_tag_nonzero = decide_tag_nz(terms);
                    (Ok(false), under_tag, Ok(false), under_tag_nonzero)
                }
                Validity::Nonzero => {
                    let nonzero = decide_nz(terms);
                    if matches!(nonzero, Ok(true)) {
                        continue;
                    }
                    let under_tag_nonzero = decide_tag_nz(terms);
                    (Ok(false), Ok(false), nonzero, under_tag_nonzero)
                }
                Validity::UnderTagNonzero => {
                    let under_tag_nonzero = decide_tag_nz(terms);
                    if matches!(under_tag_nonzero, Ok(true)) {
                        continue;
                    }
                    (Ok(false), Ok(false), Ok(false), under_tag_nonzero)
                }
                Validity::Never => continue,
            };

            if let (Ok(ok_always), Ok(ok_tag), Ok(ok_nz), Ok(ok_tag_nz)) =
                (&always, &under_tag, &nonzero, &under_tag_nonzero)
            {
                let next = best_validity(has_payload, cur, *ok_always, *ok_tag, *ok_nz, *ok_tag_nz);
                if next != cur {
                    immediate.push((slot, next));
                }
            } else {
                self.pending_invariants.push(EdgeCheck {
                    label: label.to_string(),
                    slot,
                    has_payload,
                    current: cur,
                    always,
                    under_tag,
                    nonzero,
                    under_tag_nonzero,
                });
            }
        }
        let written = self
            .notes
            .loops
            .get_mut(label)
            .ok_or("a loop has no record")?;
        written.pointers.extend(new_pointers);
        let mut changed = false;
        for (slot, next) in immediate {
            let slot_inv = written.invariants.entry(slot).or_insert(Validity::Always);
            let after = slot_inv.meet(next);
            if after != *slot_inv {
                *slot_inv = after;
                changed = true;
            }
        }
        if changed && !is_entry {
            self.weakened = true;
        }
        Ok(())
    }

    pub(super) fn check_pointers(
        &mut self,
        state: &State,
        header: &Header,
        where_: &str,
    ) -> Step<()> {
        if self.is_learning {
            return Ok(());
        }
        let mut tracked = BTreeSet::new();
        slots(state, &header.objects, &mut tracked);
        tracked.extend(header.pointers.keys());
        for slot @ (index, at, len) in tracked {
            let invariant = match header.pointers.get(&slot) {
                Some(it) => it.clone(),
                None => Invariant {
                    paired: self.paired_slot(&header.pairs, slot)?,
                    ..Invariant::default()
                },
            };
            let terms = &mut self.m.terms;
            let bytes = state.objects[index].bytes.part(terms, at, len)?;
            let (address, llvm_incoming) = incoming(terms, &bytes)?;
            let Some(required) = invariant.at_edge(terms, state, address)? else {
                continue;
            };
            let has_origin =
                edge_has_origin(terms, state, slot, &invariant, address, llvm_incoming)?;
            let not_required = terms.not(required.valid);
            let goal = terms.or(not_required, has_origin);
            self.must(state, goal, &|| {
                format!("a loop loses pointer provenance {where_} in object {index} at byte {at}")
            });
        }
        Ok(())
    }
}
