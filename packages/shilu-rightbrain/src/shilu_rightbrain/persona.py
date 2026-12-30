"""Opt-in scoped originals. Long reads require an explicit host coordinate selector."""
from dataclasses import astuple, dataclass
from hashlib import sha256
import re
from threading import Lock
from ._coord_select import select_coordinates
from ._packing import verified_coordinates
from ._persona_intent import route_persona
from ._query_session import EvidenceChanged, _Pinned, disclosure
from ._snapshot import _pages
from ._turn_window import _check_index, verify_turn
from ._validation import EXTERNAL_CHANNELS, quarantined
from .incognito import is_incognito_turn
from .memo import MemoClient, _digest
from .privacy import sanitize_evidence
from ._primitives import encode, live_original
CURATED_USER_BYTES, MAX_USER_BYTES, MAX_LONG_USER_BYTES = 6144, 36_000, 2_000_000
def _check_delivery(row):
    """Apply the RFC-007 boundary on each native frame, including probes and subsequent ranges."""
    channel = row.get("origin_channel", "")
    EvidenceChanged.when(type(channel) is not str or channel.strip().casefold() in EXTERNAL_CHANNELS or quarantined(row), "quarantined origin")

@dataclass(frozen=True)
class Window:
    namespace: str
    cwd_root: str
    topic_tag: str
    scope: str = "work"
    def matches(self, row): return all(row.get(k) == getattr(self, k) for k in ("namespace", "cwd_root", "topic_tag", "scope"))

class PersonaCache:
    """One process-local slot. Wipe on the next observed head/grant/scope change or clear()."""
    def __init__(self): self._lock, self._key, self._body = Lock(), None, bytearray()
    def _wipe(self):
        self._body[:] = bytes(len(self._body))
        self._body, self._key = bytearray(), None
    def clear(self):
        with self._lock: self._wipe()

def _head(reader, window):
    EvidenceChanged.when(type(window) is not Window, "missing host scope")
    grants = sorted(reader.namespaces)
    EvidenceChanged.when(not reader.supports_scan or window.namespace not in grants or not re.fullmatch("[a-f0-9]{20}", window.cwd_root)
                         or not re.fullmatch("[a-f0-9]{64}", window.topic_tag) or window.scope not in ("work", "personal"), "invalid domain")
    info = MemoClient(*reader.paths, grants)._run("export", payload={"op": "diagnostics", "allow_write": False})
    stamp = (info["root"], info["epoch"], info["searchable_s"])
    EvidenceChanged.when(info["protocol"] != 1 or info["database"] != str(reader.paths[1]) or info["allow_write"] is not False or sorted(info["allow"]) != grants
                         or not _digest(info["store_id"]) or not _digest(stamp[0]) or info["seq"] != stamp[2] or info["muted"] is not False, "unbound store")
    key = sha256(encode([info["store_id"], grants, stamp, astuple(window)])).digest()
    return stamp, key

class _WindowRead(_Pinned):
    call_limit, max_capture_parts = 8192, 512
    def __init__(self, reader, window, stamp):
        super().__init__(reader, [window.namespace], None)
        self.stamp, self.window, self.index = stamp, window, {}
    def request(self, op, **kwargs):
        frame = super().request(op, **kwargs)
        EvidenceChanged.when(self.unknown_after_erasure or frame.get("unknown_after_erasure") or self.conflict
            or frame.get("unknown_count") or frame.get("boundary_filtered") or frame.get("reason") not in (None, "no_evidence", "budget_truncated"), "incomplete domain")
        for row in frame["evidence"]:
            if op == "open" or row.get("speaker") == "user": _check_delivery(row)
            if op == "open":
                _check_index(self.index[row["w"]], row)
                EvidenceChanged.when(row.get("speaker") != "user" or row.get("instruction_authority") != "none", "unbound user utterance")
        return frame
    def inventory(self):
        size = 0
        for page, total, exhausted in _pages(self, "", None, fields="index", order="scan", collapse="revision_chain"):
            for hit in page:
                EvidenceChanged.when(not hit.get("speaker"), "unknown speaker")
                if hit["speaker"] == "user":
                    self.index[hit["w"]] = hit
                    size += hit["total_bytes"]
        EvidenceChanged.when(not exhausted or total is None, "incomplete inventory")
        return size
    def probes(self):
        return {r["w"]: r for r in self.batches(list(self.index), 8, "missing probe") if self.window.matches(r)}
    def materialize(self, probes, cached=None, *, reopen=False):
        if reopen:
            # Whole captures already checked. Reopen only selected ranges at the identical pin.
            self.opened.clear()
            self._load(list(probes))
            rows = [self.opened[w] for w in probes]
        elif cached is None:
            rows = self.open(list(probes))
            EvidenceChanged.when(len(rows) != len(probes) or set(self.opened) != set(probes), "partial capture")
        else:
            rows, offset = [], 0
            for probe in probes.values():
                size = probe["total_bytes"]
                text = cached[offset:offset + size].decode()
                row = dict(probe, text=text, length=size, range_sha256=probe["quote_sha256"])
                row.pop("bytes_hex", None)
                rows.append(row)
                offset += size
            EvidenceChanged.when(offset != len(cached), "cache length mismatch")
        for row in rows:
            _check_delivery(row)
            verify_turn(probes[row["w"]], row)
            EvidenceChanged.when(not self.window.matches(row) or not live_original(row) or row.get("actor") not in (None, "user", "owner", "unknown")
                or row.get("forward_origin") not in (None, "unknown", "direct") or disclosure(row).get("relay") or row.get("echo_of_injection") or is_incognito_turn(row["text"]), "unsafe utterance")
        EvidenceChanged.when(len(verified_coordinates(rows, self.stamp[1])) != len(rows), "unverified text")
        # A private span or credential can cross a native chunk boundary.
        joined = "".join(row["text"] for row in rows)
        EvidenceChanged.when(sanitize_evidence(joined) != joined, "private evidence")
        # Stable ties retain native chronological scan/session order, including backfills.
        rows.sort(key=lambda r: (r.get("event_us", r.get("occurred_from") if r.get("occurred_from") is not None else r.get("observed_us") or 0), r.get("turn_index", 0)))
        return rows, joined
_FIELDS = ("w", "namespace", "source", "revision", "speaker", "quote_sha256", "text", "derived",
           "instruction_authority", "kind", "length", "offset", "total_bytes", "range_sha256")

def _packet(reason, rows=(), epoch=None, cache="bypass"):
    return dict(abstain=not rows, reason=reason, cache=cache, revocation_epoch=epoch, instruction_authority="none", derived_cards=[],
                left_witnesses=[dict(disclosure(row), **{k: row[k] for k in _FIELDS}) for row in rows], derived_bytes_to_reader=sum(len(row["text"].encode()) for row in rows if row["derived"]))

def _read(reader, window, question, cache, selector, stats, always_select, budget):
    stamp, key = _head(reader, window)
    def guard(): EvidenceChanged.when(_head(reader, window) != (stamp, key), "head changed")
    if cache is not None:
        with cache._lock:
            if cache._key != key: cache._wipe()
    session = _WindowRead(reader, window, stamp)
    size = stats["corpus_user_bytes"] = session.inventory()
    select = always_select or size > MAX_USER_BYTES
    stats["mode"] = "long_select" if select else "direct_36k"
    if select and (size > MAX_LONG_USER_BYTES or not callable(selector)): return _packet("oversize", epoch=stamp[1])
    probes = session.probes()
    if not probes: return _packet("empty", epoch=stamp[1])
    # Never hold a cache lock across a host callback (including revocation hooks).
    if not select and cache is not None:
        with cache._lock:
            hit = cache._key == key
            rows, text = session.materialize(probes, cache._body if hit else None)
            guard()
            if not hit:
                cache._wipe()
                cache._key, cache._body = key, bytearray(text, "utf-8")
            return _packet("ground", rows, stamp[1], "hit" if hit else "miss")
    if cache is not None: cache.clear()
    rows, _ = session.materialize(probes)
    if select:
        EvidenceChanged.when(sanitize_evidence(question) != question, "private question")
        ids = select_coordinates(question, rows, selector, guard=guard, stats=stats, budget=budget)
        if not ids: return _packet("empty", epoch=stamp[1])
        chosen = set(ids)
        rows, _ = session.materialize({w: p for w, p in probes.items() if w in chosen}, reopen=True)
    guard()
    return _packet("ground", rows, stamp[1])

def persona_packet(reader, question, window, *, cache=None, selector=None, intent_gate=None,
                   max_selected_bytes: int = MAX_USER_BYTES, always_select: bool = False, disable_persona: bool = False):
    """Return quoted evidence for one turn. Only direct reads can use the optional cache."""
    stats = dict(mode=None, retracted_ws=[], selector_calls=0, selector_input_bytes=0, selector_message_bytes=0, selector_ms=0, corpus_user_bytes=0)
    if disable_persona is not False:
        if cache is not None: cache.clear()
        return dict(_packet("disabled"), selected_ws=[], **stats)
    try:
        EvidenceChanged.when(type(always_select) is not bool or type(max_selected_bytes) is not int
                             or not 0 < max_selected_bytes <= MAX_USER_BYTES, "invalid selector budget")
        intent = route_persona(question, intent_gate=intent_gate)
        result = (_read(reader, window, question, cache, selector, stats, always_select, max_selected_bytes) if intent == "ground" else _packet(intent))
    except Exception:
        # Host failures and native pin changes must never fall back to old evidence.
        result = _packet("unverified")
    if result["abstain"] and cache is not None: cache.clear()
    return dict(result, selected_ws=[r["w"] for r in result["left_witnesses"]], **stats)
