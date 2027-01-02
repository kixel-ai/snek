//! Reads the package that `mirtext` writes of a proven crate: its MIR, and what its public items ask of a caller.
//!
//! It is one line-broken JSON object, whose keys are in order at each level, so one proof has one text and one hash:
//!
//! - `schema_version` is [`SCHEMA_VERSION`]. This refuses any other.
//! - `provenance` carries the authenticated MIR kind and exact axiom list. It is required even for unproved inputs.
//! - `program` has the items of the MIR, each a function, type, impl, static or thread-local. Their order is that in which
//!   `mirtext` reached them. Words such as `add.strict` are what Rattle's semantics calls something, and the bits of a
//!   constant are a string, as they can be more than 64.
//! - `interface` is the [`Interface`], without its targets. Each [type](crate::interface::Type) there is the compiler's own,
//!   with no alias in it.
//! - `targets` has what the `targets` attribute of each crate names.
//!
//! - `metadata` may be left out, and is the one place whose keys this doesn't know and ignores. It is only for diagnostics, such as
//!   where an item is in the source. Nothing that a proof or a safe caller relies on may be there, since an older reader misses it:
//!   any change to `program`, `interface` or `targets` needs another [`SCHEMA_VERSION`].
//!
//! `mirtext program` writes one that only has the `program` and its version.
//!
//! [`hosted`] reads another file, of a whole program that calls Rust. Neither reader takes the other's.
//!
//! No other field has a default. A function whose body has a construct that [`crate::syntax`] lacks is refused only if a translation
//! reaches it, and anything else that isn't as this says fails here.

mod decode;
mod hosted;
mod text;
pub(crate) mod wire;

use crate::interface::Interface;
use crate::syntax::Program;
use serde::Deserialize;
use serde::de::IgnoredAny;
use std::collections::BTreeMap;

pub use hosted::{HOSTED_VERSION, hosted};

type Result<T> = std::result::Result<T, String>;

/// The only version that this reads. `SCHEMA_VERSION` in `rattle/mirtext/src/main.rt` is the one that is written.
pub const SCHEMA_VERSION: u32 = 5;

/// The kind repeated inside the checksummed MIR payload. A package must itself
/// come from a trusted verdict or a verified digest before relying on this.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum MirKind {
    ProvedMir,
    ConditionalMir,
    #[default]
    UnprovedMir,
}

/// The exact text of the verdict's axiom list travels with its kind.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    pub kind: MirKind,
    pub axioms: String,
}

impl Provenance {
    fn validate(&self) -> Result<()> {
        match self.kind {
            // Rattle permits independently trusted logic axioms on this
            // kind. Snek has no policy for accepting such assumptions.
            MirKind::ProvedMir if !self.axioms.is_empty() => {
                Err("ProvedMir with logic axioms is unsupported".into())
            }
            MirKind::ConditionalMir if self.axioms.trim().is_empty() => {
                Err("ConditionalMir has no axioms".into())
            }
            MirKind::UnprovedMir if !self.axioms.is_empty() => {
                Err("UnprovedMir cannot attest axioms".into())
            }
            _ => Ok(()),
        }
    }

    fn require_verdict(&self) -> Result<()> {
        self.validate()?;
        if self.kind == MirKind::UnprovedMir {
            return Err("UnprovedMir is not a verdict".into());
        }
        Ok(())
    }
}

/// The MIR of a proven crate, and its public items.
#[derive(Clone, Debug)]
pub struct Package {
    pub program: Program,
    pub interface: Interface,
}

/// A package whose bytes matched the repository's committed `rpkg.sha256`.
/// The fields stay private so callers cannot claim provenance for synthetic
/// MIR by constructing this value directly.
#[derive(Clone, Debug)]
pub struct VerifiedPackage {
    package: Package,
    digest: String,
    folder: std::path::PathBuf,
}

impl VerifiedPackage {
    pub(crate) fn new(package: Package, digest: String, folder: std::path::PathBuf) -> Self {
        Self {
            package,
            digest,
            folder,
        }
    }

    pub fn package(&self) -> &Package {
        &self.package
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }

    pub fn folder(&self) -> &std::path::Path {
        &self.folder
    }

    pub fn into_package(self) -> Package {
        self.package
    }
}

impl std::ops::Deref for VerifiedPackage {
    type Target = Package;

    fn deref(&self) -> &Package {
        &self.package
    }
}

/// Explicit escape hatch for synthetic unit-test programs. Production loaders
/// should use [`crate::proof::load`], which returns [`VerifiedPackage`].
#[derive(Clone, Debug)]
pub struct UnverifiedPackage(Package);

impl UnverifiedPackage {
    pub fn for_testing(package: Package) -> Self {
        Self(package)
    }

    pub fn into_package(self) -> Package {
        self.0
    }
}

impl Package {
    /// Reads what `mirtext package` wrote.
    pub fn read(json: &[u8]) -> Result<Package> {
        let whole: Whole = parse(json)?;
        whole.provenance.require_verdict()?;
        Self::decode(whole)
    }

    /// Explicitly permits a package without a verdict for tooling and tests.
    pub fn read_unproved(json: &[u8]) -> Result<Package> {
        Self::decode(parse(json)?)
    }

    fn decode(whole: Whole<'_>) -> Result<Package> {
        let interface = checked_interface(whole.interface, whole.targets)?;
        Ok(Package {
            program: decode::program(&whole.program, whole.provenance)?,
            interface,
        })
    }
}

fn checked_interface(
    mut interface: Interface,
    targets: BTreeMap<String, Vec<String>>,
) -> Result<Interface> {
    for (path, it) in &interface.types {
        if it.variances.len() != it.lifetimes.len() {
            return Err(format!(
                "this package is damaged: {path} has {} variances for {} lifetimes",
                it.variances.len(),
                it.lifetimes.len()
            ));
        }
    }
    interface.targets = targets;
    Ok(interface)
}

/// Reads only what `mirtext program` wrote. Full packages require [`Package::read`].
pub fn program(json: &[u8]) -> Result<Program> {
    let bare: Bare = parse(json)?;
    bare.provenance.require_verdict()?;
    decode::program(&bare.program, bare.provenance)
}

/// Explicitly permits unproved entries, including marked MIR and joined bodies.
pub fn unproved_program(json: &[u8]) -> Result<Program> {
    let bare: Bare = parse(json)?;
    decode::program(&bare.program, bare.provenance)
}

/// Compare every wire item, including missing items and constructs not yet
/// supported by the translators. The package also contains the thread finalizer.
pub fn compare_joined(
    entry: &str,
    joined: &[u8],
    verdict: &[u8],
    package: &[u8],
    expected: MirKind,
) -> Result<(Program, Option<Interface>)> {
    let proven: Bare = parse(verdict)?;
    proven.provenance.require_verdict()?;
    if proven.provenance.kind != expected {
        return Err(format!(
            "expected {expected:?}, got {:?}",
            proven.provenance.kind
        ));
    }
    let joined: Bare = parse(joined)?;
    joined.provenance.validate()?;
    if joined.provenance.kind != MirKind::UnprovedMir {
        return Err("the joined bodies must be UnprovedMir".into());
    }
    if joined.program != proven.program {
        return Err("the joined MIR isn't the one that was proven".into());
    }
    if !joined
        .program
        .iter()
        .any(|it| matches!(it, wire::Item::Function(f) if f.name == entry))
    {
        return Err(format!("the verdict lacks entry {entry}"));
    }
    let pkg = any_package(package)?;
    if pkg.provenance != joined.provenance {
        return Err("the hosted package must come from the unproved join".into());
    }
    let mut packed = std::collections::HashMap::new();
    for item in &pkg.program {
        if packed.insert(item.key(), item).is_some() {
            return Err(format!(
                "duplicate item in hosted package: {:?}",
                item.key()
            ));
        }
    }
    for item in &joined.program {
        if packed.get(&item.key()) != Some(&item) {
            return Err(format!(
                "the hosted package differs from the joined MIR at {:?}",
                item.key()
            ));
        }
    }
    Ok((
        decode::program(&pkg.program, proven.provenance)?,
        pkg.interface,
    ))
}

/// Read either shape once, with the same checks for display and for the hosted witness.
fn any_package(json: &[u8]) -> Result<AnyPackage<'_>> {
    let mut pkg: AnyPackage = parse(json)?;
    pkg.provenance.validate()?;
    if let Some(interface) = pkg.interface.take() {
        let targets = pkg
            .targets
            .take()
            .ok_or("this isn't a package of `mirtext`: missing field `targets`")?;
        pkg.interface = Some(checked_interface(interface, targets)?);
    } else if pkg.targets.is_some() {
        return Err("this isn't a package of `mirtext`: unknown field `targets`".into());
    } else if pkg.metadata.is_some() {
        return Err("this isn't a package of `mirtext`: unknown field `metadata`".into());
    }
    Ok(pkg)
}

/// The text of the MIR in either, as [`crate::parse`] reads it. With `functions`, it is only that of
/// these, and of the types that they name.
pub fn text(json: &[u8], functions: &[String]) -> Result<String> {
    let pkg = any_package(json)?;
    if functions.is_empty() {
        Ok(text::all(&pkg.program))
    } else {
        text::some(&pkg.program, functions)
    }
}

trait HasVersion {
    fn schema_version(&self) -> u32;
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Whole<'a> {
    schema_version: u32,
    provenance: Provenance,
    #[serde(borrow)]
    program: Vec<wire::Item<'a>>,
    interface: Interface,
    targets: BTreeMap<String, Vec<String>>,
    #[serde(default, rename = "metadata")]
    _metadata: Metadata,
}

impl HasVersion for Whole<'_> {
    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

/// What only helps a reader of diagnostics, by names that this needn't know. No safety may rest on it.
type Metadata = BTreeMap<String, IgnoredAny>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bare<'a> {
    schema_version: u32,
    provenance: Provenance,
    #[serde(borrow)]
    program: Vec<wire::Item<'a>>,
}

impl HasVersion for Bare<'_> {
    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

/// Deserializes a field that may be omitted, while still rejecting explicit JSON `null`.
fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    from: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(from).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnyPackage<'a> {
    schema_version: u32,
    provenance: Provenance,
    #[serde(borrow)]
    program: Vec<wire::Item<'a>>,
    #[serde(default, deserialize_with = "present")]
    interface: Option<Interface>,
    #[serde(default, deserialize_with = "present")]
    targets: Option<BTreeMap<String, Vec<String>>>,
    #[serde(default, deserialize_with = "present")]
    metadata: Option<Metadata>,
}

impl HasVersion for AnyPackage<'_> {
    fn schema_version(&self) -> u32 {
        self.schema_version
    }
}

#[derive(Deserialize)]
struct Version {
    schema_version: u32,
}

fn wrong_version(version: u32) -> String {
    format!("this package has the schema version {version}, and this only reads {SCHEMA_VERSION}")
}

fn parse<'a, T: Deserialize<'a> + HasVersion>(json: &'a [u8]) -> Result<T> {
    let damaged = |it: serde_json::Error| format!("this isn't a package of `mirtext`: {it}");
    match deserialize::<T>(json) {
        Ok(value) => {
            if value.schema_version() != SCHEMA_VERSION {
                return Err(wrong_version(value.schema_version()));
            }
            Ok(value)
        }
        Err(error) => {
            // Only on failure: check the header alone so a missing or mismatched `schema_version`
            // reports the exact version diagnostic ahead of any structural mismatch.
            let version: Version = deserialize(json).map_err(damaged)?;
            if version.schema_version != SCHEMA_VERSION {
                return Err(wrong_version(version.schema_version));
            }
            Err(damaged(error))
        }
    }
}

fn deserialize<'a, T: Deserialize<'a>>(json: &'a [u8]) -> serde_json::Result<T> {
    let mut from = serde_json::Deserializer::from_slice(json);
    // Statements are nested as deeply as their source.
    from.disable_recursion_limit();
    let value = T::deserialize(&mut from)?;
    from.end()?;
    Ok(value)
}
