//! Compatibility profile for host-supplied structured enumerations. A plan of
//! indices to reread, never a native execution permission or evidence payload.
use super::*;
type Stamp = (String, u64, u64);
#[derive(Deserialize, PartialEq, Eq)]
struct Domain {
    worktree: String,
    namespace: String,
    scope: String,
}
fn identifier(s: &str) -> bool {
    let word = |c: char| c == '_' || c.is_alphanumeric();
    s.starts_with(word) && s.chars().all(|c| word(c) || ".:/-".contains(c))
}
impl Domain {
    fn explicit(&self) -> bool {
        identifier(&self.worktree) && identifier(&self.namespace) && identifier(&self.scope)
    }
}
#[derive(Deserialize, PartialEq, Eq)]
struct Key {
    domain: Domain,
    subject: String,
    key: String,
}
impl Key {
    fn structured(&self) -> bool {
        self.domain.explicit() && identifier(&self.subject) && identifier(&self.key)
    }
}
#[derive(Deserialize)]
struct Read {
    domain: Domain,
    w: u64,
    offset: u64,
    length: u64,
    range_sha256: String,
}
#[derive(Deserialize)]
struct Absence {
    target: Key,
    start: u64,
    end: u64,
    snapshot: Stamp,
    exhausted: bool,
    enumerated: u64,
    total: u64,
    method: String,
    query: String,
    next_start: Option<u64>,
    unknown_after_erasure: bool,
}
#[derive(Deserialize)]
struct Coverage {
    snapshot: Stamp,
    revocation_epoch: u64,
    grants: Vec<Domain>,
    positive_reads: Vec<Read>,
    negative_reads: Vec<Absence>,
    authority_keys: Vec<Key>,
    coverage_gaps: Vec<String>,
}
#[derive(Deserialize)]
struct Change {
    seq: u64,
    target: Key,
    at: u64,
    kind: String,
    w: Option<u64>,
    offset: u64,
    length: Option<u64>,
    range_sha256: Option<String>,
}
#[derive(Deserialize)]
struct Head {
    snapshot: Stamp,
    committed_s: u64,
    epoch_floor: u64,
    sequence_floor: u64,
    grants: Vec<Domain>,
    base: Stamp,
    changes: Vec<Change>,
}
fn overlap(p: &Read, c: &Change) -> bool {
    if p.domain != c.target.domain || Some(p.w) != c.w {
        return false;
    }
    let Some(len) = c.length else { return true };
    if (p.offset, p.length, Some(&p.range_sha256)) == (c.offset, len, c.range_sha256.as_ref()) {
        return c.kind == "erase";
    }
    c.offset < p.offset + p.length && p.offset < c.offset + len
}
fn matching<T>(items: &[T], test: impl Fn(&T) -> bool) -> Vec<usize> {
    items
        .iter()
        .enumerate()
        .filter_map(|(i, item)| test(item).then_some(i))
        .collect()
}
pub fn plan(receipt: Value, head: Value) -> Result<Value> {
    let r: Coverage = serde_json::from_value(receipt)?;
    let h: Head = serde_json::from_value(head)?;
    let (cursor, epoch, seq) = &h.snapshot;
    ensure!(
        !cursor.trim().is_empty()
            && !r.snapshot.0.trim().is_empty()
            && r.snapshot.1 == r.revocation_epoch
            && *epoch >= r.revocation_epoch.max(h.epoch_floor)
            && h.committed_s >= h.sequence_floor.max(r.snapshot.2).max(*seq)
    );
    ensure!(!r.grants.is_empty() && r.grants.iter().chain(&h.grants).all(Domain::explicit));
    let revoked = || json!({"status":"INVALIDATED","slice":[[],[],[],[]]});
    if *epoch > r.revocation_epoch || r.grants.iter().any(|g| !h.grants.contains(g)) {
        return Ok(revoked());
    }
    ensure!(
        !r.positive_reads.is_empty() || !r.negative_reads.is_empty() || !r.coverage_gaps.is_empty()
    );
    ensure!(r.positive_reads.iter().all(|p| r.grants.contains(&p.domain)
        && p.w > 0
        && p.length > 0
        && valid(&p.range_sha256)));
    ensure!(
        r.authority_keys
            .iter()
            .all(|k| k.structured() && r.grants.contains(&k.domain))
    );
    ensure!(r.negative_reads.iter().all(|n| n.target.structured()
        && r.grants.contains(&n.target.domain)
        && n.start < n.end
        && n.snapshot == r.snapshot
        && n.exhausted
        && n.enumerated == n.total
        && n.method == "structured"
        && n.query.is_empty()
        && n.next_start.is_none()
        && !n.unknown_after_erasure));
    let lag = *seq < h.committed_s;
    if !lag {
        ensure!(
            h.base == r.snapshot
                && (cursor == &r.snapshot.0) == (*seq == r.snapshot.2)
                && r.snapshot.2 + h.changes.len() as u64 == *seq
        );
        for (i, c) in h.changes.iter().enumerate() {
            ensure!(
                c.target.structured()
                    && c.seq == r.snapshot.2 + i as u64 + 1
                    && c.w != Some(0)
                    && c.length != Some(0)
                    && matches!(
                        c.kind.as_str(),
                        "write" | "veto" | "authority" | "revoke" | "replace" | "erase"
                    )
                    && (!matches!(c.kind.as_str(), "replace" | "erase") || c.w.is_some())
            );
        }
    }
    let changes = if lag { &[][..] } else { h.changes.as_slice() };
    let touches =
        |n: &Absence, c: &Change| n.target == c.target && (n.start..n.end).contains(&c.at);
    if changes.iter().any(|c| {
        c.kind == "revoke" && r.authority_keys.contains(&c.target)
            || c.kind == "erase" && r.positive_reads.iter().any(|p| overlap(p, c))
    }) {
        return Ok(revoked());
    }
    let pos = matching(&r.positive_reads, |p| {
        lag || changes.iter().any(|c| overlap(p, c))
    });
    let neg = matching(&r.negative_reads, |n| {
        lag || changes.iter().any(|c| touches(n, c))
    });
    let keys = matching(&r.authority_keys, |k| {
        lag || changes.iter().any(|c| c.target == *k)
    });
    let veto = changes
        .iter()
        .any(|c| c.kind == "veto" && r.negative_reads.iter().any(|n| touches(n, c)));
    let gaps = if lag {
        vec!["index_lag".to_string()]
    } else {
        r.coverage_gaps
    };
    let status = if !lag && (veto || !keys.is_empty() || !pos.is_empty()) {
        "INVALIDATED"
    } else if !neg.is_empty() || !gaps.is_empty() {
        "MUST_REREAD"
    } else {
        "VALID"
    };
    Ok(json!({"status":status,"slice":[pos,neg,keys,gaps]}))
}
