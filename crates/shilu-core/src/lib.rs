//! Format 7. No clock, filesystem, database or model access.
pub mod envelope;
pub mod search;
pub mod text;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};
pub type Hash = [u8; 32];
pub type Id = i64;
pub fn hash(b: impl AsRef<[u8]>) -> Hash {
    Sha256::digest(b).into()
}

/// Self-delimiting fields. Tags and integers have exactly one representation.
#[derive(Default)]
pub struct Wire(pub Vec<u8>);
impl Wire {
    pub fn i(&mut self, x: i64) -> &mut Self {
        self.0.extend(x.to_be_bytes());
        self
    }
    pub fn bytes(&mut self, x: &[u8]) -> &mut Self {
        self.i(x.len() as i64);
        self.0.extend(x);
        self
    }
    pub fn digest(&self) -> Hash {
        hash(&self.0)
    }
}
pub struct Decoder<'a>(pub &'a [u8]);
impl<'a> Decoder<'a> {
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (v, t) = self.0.split_at_checked(n)?;
        self.0 = t;
        Some(v)
    }
    pub fn i(&mut self) -> Option<i64> {
        Some(i64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    pub fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.i()?.try_into().ok()?;
        self.take(n)
    }
}

/// RFC 9162 §2.1.1. Fold complete subtrees from right to left, never pad leaves.
#[derive(Default)]
pub struct Merkle {
    stack: Vec<Option<Hash>>,
    pub count: i64,
}
fn branch(l: Hash, r: Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([1]);
    h.update(l);
    h.update(r);
    h.finalize().into()
}
impl Merkle {
    pub fn push(&mut self, leaf: &[u8]) {
        let mut h = Sha256::new();
        h.update([0]);
        h.update(leaf);
        let mut v = h.finalize().into();
        self.count += 1;
        for slot in &mut self.stack {
            if let Some(l) = slot.take() {
                v = branch(l, v)
            } else {
                *slot = Some(v);
                return;
            }
        }
        self.stack.push(Some(v))
    }
    pub fn root(&self) -> Hash {
        self.stack
            .iter()
            .flatten()
            .copied()
            .reduce(|r, l| branch(l, r))
            .unwrap_or_else(|| hash([]))
    }
}
pub fn chain(
    prev: Hash,
    s: Id,
    time: i64,
    op: i64,
    idem: Hash,
    request: Hash,
    tree: &Merkle,
) -> Hash {
    Wire::default()
        .bytes(b"shilu/7/chain")
        .bytes(&prev)
        .i(s)
        .i(time)
        .i(op)
        .bytes(&idem)
        .bytes(&request)
        .i(tree.count)
        .bytes(&tree.root())
        .digest()
}
#[derive(Clone, Debug)]
pub struct SourceRevision {
    pub namespace: String,
    pub source: Vec<u8>,
    pub version: String,
    pub parent: Option<Id>,
    pub format: i64,
    pub access: String,
    pub raw: Vec<u8>,
    pub units: Vec<Unit>,
}
#[derive(Clone, Debug)]
pub struct Unit {
    pub logical: Vec<u8>,
    pub family: Vec<u8>,
    pub kind: i64,
    pub ranges: Vec<Range<usize>>,
    pub private: Vec<u8>,
    pub witnesses: Vec<Witness>,
}
#[derive(Clone, Debug)]
pub struct Witness {
    pub span: Range<usize>,
    pub kind: i64,
    pub observed: i64,
    pub occurred: (Option<i64>, Option<i64>),
    pub legacy: Option<Id>,
    pub bindings: Vec<Binding>,
}
impl Witness {
    pub fn new(span: Range<usize>, kind: i64) -> Self {
        Self {
            span,
            kind,
            observed: 0,
            occurred: (None, None),
            legacy: None,
            bindings: vec![],
        }
    }
}
#[derive(Clone, Debug)]
pub struct Binding {
    pub subject: Vec<u8>,
    pub role: i64,
    pub grade: i64,
    pub span: Option<usize>,
    pub from: Option<i64>,
    pub to: Option<i64>,
}
impl Unit {
    pub fn text(logical: &[u8], offset: usize, text: &str) -> Self {
        let mut witnesses = vec![];
        let mut start = 0;
        while start < text.len() {
            // Keep authenticated coordinates stable. The lexical projection
            // carries boundary tokens across these disjoint byte ranges.
            let end = text.floor_char_boundary((start + 4096).min(text.len()));
            witnesses.push(Witness::new(offset + start..offset + end, 1));
            start = end
        }
        Self {
            logical: logical.into(),
            family: logical.into(),
            kind: 1,
            ranges: std::iter::once(offset..offset + text.len()).collect(),
            private: vec![],
            witnesses,
        }
    }
}
impl SourceRevision {
    pub fn text(namespace: &str, source: &[u8], version: &str, text: &str) -> Self {
        Self {
            namespace: namespace.into(),
            source: source.into(),
            version: version.into(),
            parent: None,
            format: 1,
            access: "local".into(),
            raw: text.as_bytes().to_vec(),
            units: vec![Unit::text(source, 0, text)],
        }
    }
}
#[repr(i64)]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum Op {
    Assert = 1,
    Retire,
    Challenge,
    Reinstate,
}
#[derive(Clone, Debug)]
pub struct AuthorityAction {
    pub id: Id,
    pub known: Id,
    pub scope: String,
    pub subject: Hash,
    pub key: String,
    pub op: Op,
    pub actor: Hash,
    pub authority: i64,
    pub policy: Id,
    pub basis: Id,
    pub value: Option<Id>,
    pub target: Option<Id>,
    pub from: i64,
    pub to: Option<i64>,
}
impl AuthorityAction {
    pub fn witnesses(&self) -> impl Iterator<Item = Id> {
        [self.policy, self.basis].into_iter().chain(self.value)
    }
}
#[repr(i64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relation {
    Owns = 1,
    DependsOn,
    BasisOf,
    SharedBy,
}
#[derive(Clone, Debug)]
pub struct Dependency {
    pub src: Id,
    pub dst: Id,
    pub relation: Relation,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErasurePlan {
    pub base: Id,
    pub root: Hash,
    pub epoch: i64,
    pub selector: Hash,
    pub targets: Vec<Id>,
}
impl ErasurePlan {
    pub fn digest(&self) -> Hash {
        let mut w = Wire::default();
        w.bytes(b"shilu/7/erase")
            .i(self.base)
            .bytes(&self.root)
            .i(self.epoch)
            .bytes(&self.selector);
        for id in &self.targets {
            w.i(*id);
        }
        w.digest()
    }
}
pub struct Revocation {
    pub epoch: i64,
    pub seq: Id,
    pub journal_hash: Hash,
    pub plan_hash: Hash,
}
pub struct StateQuery<'a> {
    pub scope: &'a str,
    pub subject: Hash,
    pub key: &'a str,
    pub valid_at: i64,
    pub known_at: Id,
    pub min_authority: i64,
    pub denied_witnesses: &'a BTreeSet<Id>,
}
#[derive(Default, Debug, PartialEq, Eq)]
pub struct State {
    pub active: Vec<Id>,
    pub challenged: Vec<Id>,
    pub unknown_after_erasure: bool,
}
pub fn resolve_state(actions: &[AuthorityAction], q: &StateQuery<'_>) -> State {
    let mut ordered: Vec<_> = actions
        .iter()
        .filter(|a| {
            a.scope == q.scope
                && a.key == q.key
                && a.subject == q.subject
                && a.known <= q.known_at
                && a.from <= q.valid_at
                && a.to.is_none_or(|t| q.valid_at < t)
                && a.authority >= q.min_authority
        })
        .collect();
    ordered.sort_by_key(|a| (a.known, a.id));
    let mut assertions = BTreeMap::new();
    let mut erased = false;
    for a in ordered {
        let denied = a.witnesses().any(|w| q.denied_witnesses.contains(&w));
        // Authority was checked at commit. A termination is structural and
        // survives loss of its evidence, never returning that evidence.
        if denied && a.op != Op::Retire {
            erased |= a.op == Op::Assert;
            continue;
        }
        if a.op == Op::Assert {
            assertions.insert(a.id, (a.authority, Op::Assert));
        } else if let Some(t) = a.target
            && let Some((grade, status)) = assertions.get_mut(&t)
            && a.authority >= *grade
            && (*status != Op::Retire || a.op == Op::Reinstate)
        {
            erased |= denied;
            *status = a.op;
        }
    }
    let mut state = State::default();
    for (id, (_, status)) in assertions {
        match status {
            Op::Assert | Op::Reinstate => state.active.push(id),
            Op::Challenge => state.challenged.push(id),
            Op::Retire => (),
        }
    }
    state.unknown_after_erasure = erased && state.active.is_empty() && state.challenged.is_empty();
    state
}
#[derive(Clone, Debug)]
pub struct ReadPlan {
    pub physical_domain: Hash,
    pub allowed_ownership_set: BTreeSet<Hash>,
    pub capability: String,
    pub valid_at: i64,
    pub known_at: Id,
    pub byte_budget: usize,
    pub external_coverage: String,
    pub namespaces: BTreeSet<String>,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProjectionManifest {
    pub store_id: Hash,
    pub input_seq: Id,
    pub input_root: Hash,
    pub revocation_epoch: i64,
    pub builder_version: u32,
}
pub trait Projection {
    type Error;
    fn manifest(&self) -> &ProjectionManifest;
    type Source<'a>: ?Sized;
    fn sync(&mut self, source: &Self::Source<'_>) -> Result<(), Self::Error>;
    fn rebuild(&mut self, source: &Self::Source<'_>) -> Result<(), Self::Error>;
    fn purge(&mut self, plan: &ErasurePlan) -> Result<Hash, Self::Error>;
}
pub mod dependency;
