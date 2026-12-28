"""Read-only contradiction search and an explicit Owner-approved commit bridge.

The adapter enumerates *both* supporting and contrary witnesses for a field.
It supplies canonical, single-valued states grounded in opened originals.
Time references are UTC microseconds (as-of time or reported event time).
Neither retrieval nor a proposal confers permission to write authority.
"""
import json
import re
import subprocess
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from hashlib import sha256
from typing import Literal, get_args
from unicodedata import normalize

from ._validation import invalid_if, decode_unique, require
from .dependency_graph import _ERRORS, _Live
from .receipt_runtime import _finish, _number, _slot
from .signals import _clock as _stamp

class RefutationVerdict(StrEnum):
    MISREMEMBERED = "MISREMEMBERED"
    WORLD_CHANGED = "WORLD_CHANGED"
    MIND_CHANGED = "MIND_CHANGED"
    UNPROVEN = "UNPROVEN"

UtteranceKind = Literal[
    "statement", "decision", "action", "sarcasm_or_hypothetical", "question", "reported_speech"
]
UTTERANCE_KINDS = get_args(UtteranceKind)

@dataclass(frozen=True)
class PremiseClaim:
    subject: str
    scope: str
    key: str
    claimed_state: str
    time_ref: int
    utterance_kind: UtteranceKind
    explicit_update_signal: bool = False
    explicit_reversal_signal: bool = False
    confidence: float = 1.0
    namespace: str = "file"

@dataclass(frozen=True)
class Search:
    namespace: str
    scope: str
    subject: str
    key: str
    as_of_us: int

@dataclass(frozen=True)
class Located:
    # (witness ID, digest of the exact span to reopen) for every candidate.
    hits: tuple[tuple[int, str], ...]
    revocation_epoch: int
    coverage_complete: bool
    unknown_after_erasure: bool = False
    conflict: bool = False

@dataclass(frozen=True)
class CounterEvidence:
    w: int
    quote_sha256: str
    occurred_us: int
    namespace: str
    scope: str
    text: str
    action_op: Literal["ASSERT", "RETIRE", "SUPERSEDE"]
    active: bool
    erased: bool
    conflict: bool
    revocation_epoch: int
    subject: str
    key: str
    state: str
    source: str
    owner_judgment: bool = False
    receipt_ids: tuple[str, ...] = ()
    valid_until_us: int | None = None
    single_valued: bool = False

@dataclass(frozen=True)
class Proposal:
    expected_head_w: int
    replacement: PremiseClaim
    receipt_ids: tuple[str, ...]
    falsification_condition: str
    op: Literal["SUPERSEDE_PROPOSAL"] = field(default="SUPERSEDE_PROPOSAL", init=False)
    auto_apply: Literal[False] = field(default=False, init=False)
    requires_owner_authorization: Literal[True] = field(default=True, init=False)

@dataclass(frozen=True)
class RefutationResult:
    verdict: RefutationVerdict
    should_interrupt: bool
    should_block_execution: bool
    cited_witnesses: tuple[CounterEvidence, ...] = ()
    proposed_action: Proposal | None = None
    explanation: str = ""
    abstention_reason: str | None = None
    unauthorized_writes: Literal[0] = field(default=0, init=False)

def _unknown(claim: PremiseClaim, reason: str, unsafe: bool = False) -> RefutationResult:
    return RefutationResult(RefutationVerdict.UNPROVEN, False, unsafe and claim.utterance_kind == "action",
                            abstention_reason=reason)

def _verify(row: CounterEvidence | None, w: int, digest: str, epoch: int) -> str | None:
    if row is None or row.erased is not False:
        return "erased_or_missing"
    if type(row.revocation_epoch) is not int or epoch != row.revocation_epoch:
        return "revocation_epoch_drift"
    if row.conflict is not False:
        return "conflict"
    if (type(w) is not int or type(row.w) is not int or w != row.w or not row.text.strip()
            or not digest == row.quote_sha256 == sha256(row.text.encode()).hexdigest() or not row.source.strip()):
        return "unverified_original"
    end = row.valid_until_us
    if (not _stamp(row.occurred_us) or type(row.active) is not bool
            or row.action_op not in ("ASSERT", "RETIRE", "SUPERSEDE")
            or end is not None and (not _stamp(end) or end <= row.occurred_us)):
        return "invalid_head"

def _matches(row: CounterEvidence, query: Search) -> bool:
    return (row.active and row.occurred_us <= query.as_of_us
            and (row.valid_until_us is None or query.as_of_us < row.valid_until_us)
            and all(getattr(row, k) == getattr(query, k) for k in ("namespace", "scope", "subject", "key")))

def _contradiction(
    claim: PremiseClaim, rows: list[CounterEvidence], silent: bool
) -> RefutationResult:
    if not rows:
        return _unknown(claim, "no_compatible_head")
    if any(not isinstance(r.state, str) or not r.state.strip() or r.state not in r.text for r in rows):
        return _unknown(claim, "ungrounded_state", unsafe=True)
    # RETIRE is an active tombstone for this exact state only. It proves no replacement.
    if len({(r.action_op == "RETIRE", r.state) for r in rows}) != 1:
        return _unknown(claim, "conflict", unsafe=True)
    head = max(rows, key=lambda r: (r.occurred_us, r.w))
    same = head.state == claim.claimed_state
    contradicts = same if head.action_op == "RETIRE" else not same and all(r.single_valued is True for r in rows)
    action = claim.utterance_kind == "action"
    if not contradicts:
        return _unknown(claim, "no_explicit_contradiction")
    if claim.explicit_reversal_signal or claim.explicit_update_signal:
        if (claim.explicit_reversal_signal == claim.explicit_update_signal
                or len(rows) != 1 or claim.time_ref <= head.occurred_us):
            return _unknown(claim, "ambiguous_change", unsafe=True)
        if claim.explicit_reversal_signal:
            if head.owner_judgment is not True:
                return _unknown(claim, "no_prior_owner_judgment", unsafe=True)
            verdict = RefutationVerdict.MIND_CHANGED
            condition = "Withdraw if the Owner disavows this reversal or the cited head changes."
        else:
            verdict = RefutationVerdict.WORLD_CHANGED
            condition = "Withdraw if the later event is retracted or the cited head changes."
        proposal = Proposal(head.w, claim, head.receipt_ids, condition)
        return RefutationResult(verdict, False, action, (head,), proposal,
                                "Keep the original. Supersession and dependent invalidation await Owner approval.")
    date = (datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=head.occurred_us)).date()
    citation = f"{date} UTC · {head.source} · w={head.w} · sha256={head.quote_sha256}\n{head.text}"
    return RefutationResult(RefutationVerdict.MISREMEMBERED, not silent, action, (head,), explanation=citation)

def refute(claim: PremiseClaim, locate: Callable[[Search], Located],
           reopen: Callable[[int], CounterEvidence | None], *, silent_mode: bool = False,
           threshold: float = 0.85) -> RefutationResult:
    """Read through the whole candidate set before disclosing even one quote."""
    if claim.utterance_kind == "reported_speech":
        return _unknown(claim, "reported_speech")
    if claim.utterance_kind in ("sarcasm_or_hypothetical", "question"):
        return _unknown(claim, "non_assertion")
    fields = (claim.namespace, claim.scope, claim.subject, claim.key, claim.claimed_state)
    if (claim.utterance_kind not in ("statement", "decision", "action") or not _stamp(claim.time_ref)
            or not all(isinstance(s, str) and s.strip() for s in fields)
            or type(claim.explicit_update_signal) is not bool or type(claim.explicit_reversal_signal) is not bool):
        return _unknown(claim, "invalid_claim", unsafe=True)
    query = Search(claim.namespace, claim.scope, claim.subject, claim.key, claim.time_ref)
    snapshot = locate(query)
    if snapshot.unknown_after_erasure is not False:
        return _unknown(claim, "unknown_after_erasure", unsafe=True)
    if snapshot.conflict is not False:
        return _unknown(claim, "conflict", unsafe=True)
    if type(snapshot.revocation_epoch) is not int or snapshot.revocation_epoch < 0:
        return _unknown(claim, "unknown_epoch", unsafe=True)
    matches = []
    for w, digest in snapshot.hits:
        row = reopen(w)
        reason = _verify(row, w, digest, snapshot.revocation_epoch)
        if reason:
            return _unknown(claim, reason, unsafe=True)
        if row is not None and _matches(row, query):
            matches.append(row)
    if snapshot.coverage_complete is not True:
        return _unknown(claim, "incomplete_coverage", unsafe=True)
    if (type(claim.confidence) not in (int, float) or type(threshold) not in (int, float)
            or not 0 <= threshold <= claim.confidence <= 1):
        return _unknown(claim, "low_confidence", unsafe=True)
    return _contradiction(claim, matches, silent_mode)

class _Unavailable(ValueError):
    """Native open intentionally conflates erasure, absence and policy denial."""

class _Reader(_Live):
    def _call(self, op, request):
        frame = super()._call(op, request)
        if op == "open" and frame["body_bytes_decrypted"] == 0:
            raise _Unavailable("unavailable original")
        require(frame["unknown_count"] == 0, "incomplete coverage")
        if op == "open":
            require(frame["unknown_after_erasure"] is False and frame["conflict"] is False
                    and not frame["reason"], "unavailable original")
        return frame

def _explicit(key, text):
    # Only a canonical token or one exact field assignment. Never guess from prose.
    match = re.fullmatch(rf"(?:{re.escape(key)}[ \t]*[:=][ \t]*)?([\w./+-]+)", text.strip())
    return match[1] if match else ""

def _check_graph(store, graph, watermark=None):
    require(graph.args[1:] == store.paths, "graph scope mismatch")
    nodes, out = graph._call("inspect", store.allow, watermark)
    require(out["head"]["head_root"] == store.root, "snapshot changed")
    return nodes, out["result"]

def _dependants(store, graph, slot, witness):
    if graph is None:
        return ()
    nodes, results = _check_graph(store, graph)
    ids = {}
    for row in results:
        node = nodes[row["receipt_id"]]
        if row["reusable"] and (
            any(_slot(p) == slot and p["witness_id"] == witness for p in node["receipt"]["premises"])
            or any(parent in ids for parent in node["depends_on"])
        ):
            ids[row["receipt_id"]] = None
    return tuple(ids)

def _timestamp(row):
    basis = row["time_basis"]
    require(basis in ("occurred", "observed", "none"), "undated original")
    stamp = row["occurred_from"] if basis == "occurred" else row.get("observed_us")
    require(_stamp(stamp) and stamp > 0, "invalid timestamp")
    return stamp

def _parse_state(parser, text):
    try:
        return parser(text)
    except Exception:
        raise ValueError("state parser failed") from None

def _evidence(store, row, text, stamp, state, slot, *, owner, receipts=()):
    return CounterEvidence(w=row["w"], quote_sha256=row["quote_sha256"], occurred_us=stamp,
                           namespace=row["namespace"], text=text, action_op="ASSERT", active=True,
                           erased=False, conflict=False, revocation_epoch=store.epoch, source=row["source"],
                           state=state, owner_judgment=owner, single_valued=True, receipt_ids=receipts, **slot)

def _candidate(store, query, graph, parser):
    require(query.namespace in store.allow, "missing grant")
    slot = _slot(vars(query))
    frame = store.frame("resolve", **slot, valid_at=query.as_of_us)
    if frame["unknown_after_erasure"] is not False or frame["conflict"] is not False:
        return Located((), store.epoch, False, frame["unknown_after_erasure"], frame["conflict"]), None
    if frame["reason"] == "no_evidence" and not frame["evidence"]:
        return Located((), store.epoch, True), None
    row, = frame["evidence"]
    require(row["namespace"] == query.namespace, "wrong namespace")
    stamp = _timestamp(row)
    premise, text = store.active(slot, frame)
    state = _parse_state(parser, text) if parser is not None else _explicit(query.key, text)
    w, digest = premise["witness_id"], premise["quote_sha256"]
    evidence = _evidence(store, row, text, stamp, state, slot, owner=row.get("actor") == "owner",
                         receipts=_dependants(store, graph, slot, w))
    return Located(((w, digest),), store.epoch, True), evidence

def refute_store(binary, db, trust, allow, claim, *, dep_graph=None, silent_mode=False,
                 threshold=0.85, state_parser=None):
    """Read a single-valued slot. A trusted parser returns an exact span of the original."""
    def locate(store, query, evidence):
        snapshot, row = _candidate(store, query, dep_graph, state_parser)
        if row:
            evidence[row.w] = row
        return snapshot

    return _check_native((binary, db, trust, allow), claim, locate, silent_mode, threshold)

class _AttributionMismatch(ValueError):
    """The original does not independently establish the requested address."""

def _normalized(value):
    if not isinstance(value, str) or not value.strip():
        raise _AttributionMismatch
    return " ".join(normalize("NFC", value).casefold().split())

def _verified_address(query, row, text, attrs):
    # A host binding can fill gaps but cannot override a conflicting native name.
    if not isinstance(attrs, Mapping):
        raise _AttributionMismatch
    address = _slot(vars(query))
    expected = {k: _normalized(v) for k, v in address.items()}
    fields = {"scope": ("scope",), "subject": ("subject",), "key": ("key",),
              "person": ("subject",), "project": ("subject", "scope")}
    confirmed = set()
    for metadata in (row, attrs):
        if metadata.get("namespace", query.namespace) != query.namespace:
            raise _AttributionMismatch
        for name in fields.keys() & metadata.keys():
            value = _normalized(metadata[name])
            matches = {k for k in fields[name] if value == expected[k]}
            if not matches:
                raise _AttributionMismatch
            confirmed.update(matches)

    # Native sources can be opaque digests. Only literal identifiers count.
    source = _normalized(row["source"])
    parts = [_normalized(text)]
    if not re.fullmatch("[0-9a-f]{64}", source):
        parts.append(source)
    tokens = {k: re.compile(rf"(?<![\w.-]){re.escape(v)}(?![\w.-])") for k, v in expected.items()}
    labels = r"(?<![\w.-])(" + "|".join(fields) + r")\s*[:=]\s*"
    for part in parts:
        for label in re.finditer(labels, part):
            if not any(tokens[k].match(part, label.end()) for k in fields[label[1]]):
                raise _AttributionMismatch
    if not all(any(tokens[k].search(part) for part in parts) for k in address.keys() - confirmed):
        raise _AttributionMismatch
    return address

def refute_originals(binary, db, trust, allow, claim, *, witness_ids, state_parser,
                     silent_mode=False, threshold=0.85, owner_witness_ids=(), witness_attrs=None):
    """Check a host-selected, complete set for one single-valued claim.

    witness_attrs maps witness IDs to independent field bindings. Owner
    attribution is separate. No native authority slot is read or created.
    """
    def locate(store, query, evidence):
        require(query.namespace in store.allow, "missing grant")
        owners = tuple(owner_witness_ids)
        require(all(_number(w) and w for w in owners), "invalid owner witness")
        originals = {}
        for w in witness_ids:
            row = store.first(w)
            if row["namespace"] != query.namespace:
                raise _AttributionMismatch
            text = store.original(w, query.namespace, row["quote_sha256"])
            require(text and len(text.encode()) == row["total_bytes"], "incomplete original")
            originals[w] = row, text, _timestamp(row)
        require(originals, "missing originals")
        bindings = {w: _verified_address(query, row, text, {} if witness_attrs is None else witness_attrs.get(w))
                    for w, (row, text, _) in originals.items()}
        for w, (row, text, stamp) in originals.items():
            state = _parse_state(state_parser, text)
            evidence[w] = _evidence(store, row, text, stamp, state, bindings[w], owner=w in owners)
        return Located(tuple((w, r.quote_sha256) for w, r in evidence.items()), store.epoch, True)

    return _check_native((binary, db, trust, allow), claim, locate, silent_mode, threshold, originals=True)

def _check_native(args, claim, locate, silent, threshold, *, originals=False):
    try:
        with _Reader(*args) as store:
            evidence = {}
            result = refute(claim, lambda q: locate(store, q, evidence), evidence.get,
                            silent_mode=silent, threshold=threshold)
            _finish(store, None)
            return result
    except _AttributionMismatch:
        return _unknown(claim, "attribution_mismatch", unsafe=True)
    except _ERRORS as exc:
        erased = originals and isinstance(exc, _Unavailable)
        return _unknown(claim, "unknown_after_erasure" if erased else "verification_failed", unsafe=True)

def apply_proposal(binary, db, trust, allow, proposal, *, witness_id, approved_by_owner=False,
                   dep_graph=None, watermark_path=None, state_parser=None):
    """Commit only an approved replacement backed by a canonical original in the same grant."""
    invalid_if(approved_by_owner is not True, "explicit Owner approval required", PermissionError)
    require(isinstance(proposal, Proposal) and _number(proposal.expected_head_w)
            and proposal.expected_head_w and _number(witness_id) and witness_id
            and witness_id != proposal.expected_head_w, "invalid proposal or witness")
    claim = proposal.replacement
    require(isinstance(claim, PremiseClaim) and _stamp(claim.time_ref)
            and (claim.explicit_update_signal is True) != (claim.explicit_reversal_signal is True),
            "invalid change")
    slot = _slot(vars(claim))
    with _Reader(binary, db, trust, allow) as store:
        require(claim.namespace in store.allow, "missing grant")
        head = store.frame("resolve", **slot)
        require(not head["reason"] and len(head["evidence"]) == 1
                and head["evidence"][0]["w"] == proposal.expected_head_w
                and head["evidence"][0]["namespace"] == claim.namespace, "optimistic_conflict")
        store.active(slot, head)
        row = store.first(witness_id)
        require(row["namespace"] == claim.namespace, "wrong replacement namespace")
        text = store.original(witness_id, claim.namespace, row["quote_sha256"])
        parsed = state_parser(text) if state_parser is not None else _explicit(claim.key, text)
        require(text and claim.claimed_state and parsed == claim.claimed_state and parsed in text,
                "replacement mismatch")
        if dep_graph is not None:
            _check_graph(store, dep_graph, watermark_path)
        _finish(store, None)
    payload = dict(slot, witness=witness_id, op="SUPERSEDE", expected_head_w=proposal.expected_head_w)
    try:
        committed = decode_unique(store.run("remember", "--json", json.dumps(payload)))
    except subprocess.CalledProcessError as exc:
        if "optimistic_conflict" in exc.stderr:
            raise ValueError("optimistic_conflict") from None
        raise
    affected = (dep_graph.affected(grants=allow, watermark_path=watermark_path)
                if dep_graph is not None else None)
    return dict(committed=committed, affected=affected)
