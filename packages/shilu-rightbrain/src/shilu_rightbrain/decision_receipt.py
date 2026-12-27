"""Disposable decision dependencies. No I/O, notifications or model calls.

The host authenticates the binding, grants, enumerations and contiguous commit
log. Floors must survive restores independently of the store. Pass a fresh head
inside the execution guard. VALID describes that instant only. Time and byte
intervals are half open. The snapshot order matches unified_read.
"""
from dataclasses import dataclass
from enum import StrEnum
from re import fullmatch


class State(StrEnum):
    VALID = "VALID"
    INVALIDATED = "INVALIDATED"
    MUST_REREAD = "MUST_REREAD"
    UNVERIFIABLE = "UNVERIFIABLE"


Snapshot = tuple[str, int, int]


def _number(n):
    return type(n) is int and n >= 0


def _stamp(s):
    return (isinstance(s, tuple) and len(s) == 3 and isinstance(s[0], str)
            and bool(s[0].strip()) and _number(s[1]) and _number(s[2]))


def _id(s):
    return isinstance(s, str) and fullmatch(r"[\w][\w.:/-]*", s) is not None


@dataclass(frozen=True)
class Domain:
    worktree: str
    namespace: str
    scope: str

    def explicit(self):
        return all(map(_id, (self.worktree, self.namespace, self.scope)))


@dataclass(frozen=True)
class Key:
    domain: Domain
    subject: str
    key: str

    def structured(self):
        return (isinstance(self.domain, Domain) and self.domain.explicit()
                and _id(self.subject) and _id(self.key))


@dataclass(frozen=True)
class PositiveRead:
    domain: Domain
    w: int
    offset: int
    length: int
    range_sha256: str

    def verified_shape(self):
        return (isinstance(self.domain, Domain) and self.domain.explicit()
                and _number(self.w) and self.w > 0 and _number(self.offset)
                and _number(self.length) and self.length > 0
                and isinstance(self.range_sha256, str)
                and fullmatch("[0-9a-f]{64}", self.range_sha256) is not None)


@dataclass(frozen=True)
class NegativeRead:
    """Proof from a complete structured enumeration within a granted domain."""
    target: Key
    start: int
    end: int
    snapshot: Snapshot
    exhausted: bool
    enumerated: int
    total: int
    method: str
    query: str = ""
    next_start: int | None = None
    unknown_after_erasure: bool = False

    def proves(self, snapshot, grants):
        return (isinstance(self.target, Key) and self.target.structured()
                and self.target.domain in grants and self.method == "structured"
                and self.query == "" and self.exhausted is True
                and self.unknown_after_erasure is False and self.next_start is None
                and _number(self.start) and _number(self.end) and self.start < self.end
                and _number(self.total) and _number(self.enumerated)
                and self.enumerated == self.total
                and _stamp(self.snapshot) and self.snapshot == snapshot)


@dataclass(frozen=True)
class AmbientHit:
    """Shadow telemetry only."""
    receipt_id: str
    observed_at: int
    state: State


@dataclass(frozen=True)
class DecisionReceipt:
    snapshot: Snapshot
    revocation_epoch: int
    grants: tuple[Domain, ...]
    authority_keys: tuple[Key, ...]
    positive_reads: tuple[PositiveRead, ...]
    negative_reads: tuple[NegativeRead, ...]
    coverage_gaps: tuple[str, ...] = ()
    known_at: int | None = None
    valid_at: int | None = None
    proof: object = None
    visible_ranges: object = None
    omitted_seeds: tuple = ()
    delivered_ws: tuple = ()
    pages: tuple = ()
    messages_sha: str = ""
    answer_sha256: str = ""
    ambient_hit: AmbientHit | None = None

    def __post_init__(self):
        # JSON bindings contain lists. Keep dependency membership immutable.
        for name in ("snapshot", "grants", "authority_keys", "positive_reads",
                     "negative_reads", "coverage_gaps", "omitted_seeds", "delivered_ws", "pages"):
            if isinstance(value := getattr(self, name), list):
                object.__setattr__(self, name, tuple(value))
        accepted = tuple(n for n in self.negative_reads if isinstance(n, NegativeRead)
                         and n.proves(self.snapshot, self.grants))
        if len(accepted) != len(self.negative_reads):
            object.__setattr__(self, "negative_reads", accepted)
            object.__setattr__(self, "coverage_gaps", self.coverage_gaps + ("unproven_absence",))


@dataclass(frozen=True)
class Change:
    """One authenticated commit. Include both old and new keys for moves."""
    seq: int
    target: Key
    at: int
    kind: str = "write"
    w: int | None = None
    offset: int = 0
    length: int | None = None
    range_sha256: str | None = None

    def complete(self):
        return (_number(self.seq) and isinstance(self.target, Key) and self.target.structured()
                and _number(self.at) and self.kind in ("write", "veto", "authority", "revoke",
                                                      "replace", "erase")
                and (self.w is None or (_number(self.w) and self.w > 0))
                and (self.kind not in ("replace", "erase") or self.w is not None)
                and _number(self.offset) and (self.length is None or
                                               (_number(self.length) and self.length > 0)))


@dataclass(frozen=True)
class Head:
    snapshot: Snapshot
    committed_s: int
    epoch_floor: int
    sequence_floor: int
    grants: tuple[Domain, ...]
    base: Snapshot
    changes: tuple[Change, ...] = ()


@dataclass(frozen=True)
class Slice:
    """Only authorized dependencies to revisit. Empty on denial or unknown head."""
    positive_reads: tuple[PositiveRead, ...] = ()
    negative_reads: tuple[NegativeRead, ...] = ()
    authority_keys: tuple[Key, ...] = ()
    coverage_gaps: tuple[str, ...] = ()


def _preflight(r, h):
    if not isinstance(r, DecisionReceipt) or not isinstance(h, Head):
        return State.UNVERIFIABLE
    if not (_stamp(r.snapshot) and _stamp(h.snapshot) and _number(r.revocation_epoch)
            and r.revocation_epoch == r.snapshot[1] and _number(h.committed_s)
            and _number(h.epoch_floor) and _number(h.sequence_floor)):
        return State.UNVERIFIABLE
    cursor, epoch, indexed = h.snapshot
    if (epoch < max(r.revocation_epoch, h.epoch_floor)
            or h.committed_s < max(h.sequence_floor, r.snapshot[2], indexed)):
        return State.UNVERIFIABLE
    if not r.grants or h.grants is None or not all(
            isinstance(g, Domain) and g.explicit() for g in (*r.grants, *h.grants)):
        return State.UNVERIFIABLE
    if epoch > r.revocation_epoch or any(g not in h.grants for g in r.grants):
        return State.INVALIDATED
    if not all(isinstance(p, PositiveRead) and p.verified_shape()
               and p.domain in r.grants for p in r.positive_reads):
        return State.UNVERIFIABLE
    if not all(isinstance(k, Key) and k.structured() and k.domain in r.grants
               for k in r.authority_keys):
        return State.UNVERIFIABLE
    if not (r.positive_reads or r.negative_reads or r.coverage_gaps):
        return State.UNVERIFIABLE
    if indexed < h.committed_s:
        return State.MUST_REREAD
    if (not _stamp(h.base) or h.base != r.snapshot
            or (cursor == r.snapshot[0]) != (indexed == r.snapshot[2])
            or not isinstance(h.changes, tuple) or len(h.changes) != indexed - r.snapshot[2]):
        return State.UNVERIFIABLE
    if not all(isinstance(c, Change) and c.complete() and c.seq == seq
               for seq, c in enumerate(h.changes, r.snapshot[2] + 1)):
        return State.UNVERIFIABLE
    return None


def _overlap(p, c):
    if p.domain != c.target.domain or p.w != c.w:
        return False
    if c.length is None:
        return True
    if (c.offset, c.length, c.range_sha256) == (p.offset, p.length, p.range_sha256):
        return c.kind == "erase"
    return c.offset < p.offset + p.length and p.offset < c.offset + c.length


def _evaluate(r, h):
    guard = _preflight(r, h)
    if guard == State.MUST_REREAD:
        return guard, Slice(
            positive_reads=r.positive_reads,
            negative_reads=r.negative_reads,
            authority_keys=r.authority_keys,
            coverage_gaps=("index_lag",),
        )
    if guard:
        return guard, Slice()
    positives = tuple(p for p in r.positive_reads if any(_overlap(p, c) for c in h.changes))
    authorities = tuple(k for k in r.authority_keys if any(c.target == k for c in h.changes))
    negatives = tuple(n for n in r.negative_reads if any(
        c.target == n.target and n.start <= c.at < n.end for c in h.changes))
    if any(c.kind == "revoke" and c.target in authorities or
           c.kind == "erase" and any(_overlap(p, c) for p in positives) for c in h.changes):
        return State.INVALIDATED, Slice()
    result = Slice(positives, negatives, authorities, r.coverage_gaps)
    if positives or authorities or any(c.kind == "veto" and any(
            c.target == n.target and n.start <= c.at < n.end for n in negatives)
            for c in h.changes):
        return State.INVALIDATED, result
    if negatives or r.coverage_gaps:
        return State.MUST_REREAD, result
    return State.VALID, result


def validate(receipt: DecisionReceipt, current_head: Head) -> State:
    return _evaluate(receipt, current_head)[0]


def affected(delta: Head, receipts):
    """Preserve input order. Unknown continuity is itself a reason to block reuse."""
    return tuple(r for r in receipts if validate(r, delta) != State.VALID)


def reopen(receipt: DecisionReceipt, delta: Head) -> Slice:
    """A plan only. Recheck grants and the head again before reading."""
    return _evaluate(receipt, delta)[1]
