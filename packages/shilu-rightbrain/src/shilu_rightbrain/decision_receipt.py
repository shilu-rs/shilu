"""Compatibility adapter for host-supplied coverage proofs. No execution permission.

The host authenticates the binding, grants, enumerations and contiguous commit
log. Floors must survive restores independently of the store. Pass a fresh head
inside the execution guard. VALID describes that instant only. Time and byte
intervals are half open. The snapshot order matches unified_read.
"""
import json
import os
import subprocess
from dataclasses import asdict, dataclass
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

def _evaluate(r, h):
    from ._validation import decode_unique, require
    try:
        require(isinstance(r, DecisionReceipt) and isinstance(h, Head) and isinstance(h.changes, tuple), "shape")
        fields = ("positive_reads", "negative_reads", "authority_keys")
        payload = {k: getattr(r, k) for k in (*fields, "snapshot", "grants", "coverage_gaps", "revocation_epoch")}
        binary = os.getenv("SHILU_BINARY") or os.getenv("SHILU_TEST_BINARY") or "shilu"
        run = subprocess.run([binary, "--db", "-", "--trust", "-", "verify", "--dependencies"],
            input=json.dumps(dict(protocol=1, op="coverage", receipt=payload, head=h), default=asdict),
            capture_output=True, encoding="utf-8", timeout=30)
        frame = decode_unique(run.stdout)
        plan = frame["plan"]
        state = State(plan["status"])
        require(frame["protocol"] == 1 and run.returncode == (0 if state == State.VALID else 1), "protocol")
        pos, neg, keys, gaps = plan["slice"]
        selected = [tuple(getattr(r, f)[i] for i in ids) for f, ids in zip(fields, (pos, neg, keys))]
        return state, Slice(*selected, tuple(gaps))
    except (OSError, ValueError, LookupError, TypeError, subprocess.SubprocessError):
        return State.UNVERIFIABLE, Slice()

def validate(receipt: DecisionReceipt, current_head: Head) -> State:
    return _evaluate(receipt, current_head)[0]

def affected(delta: Head, receipts):
    """Preserve input order. Unknown continuity is itself a reason to block reuse."""
    return tuple(r for r in receipts if validate(r, delta) != State.VALID)

def reopen(receipt: DecisionReceipt, delta: Head) -> Slice:
    """A plan only. Recheck grants and the head again before reading."""
    return _evaluate(receipt, delta)[1]
