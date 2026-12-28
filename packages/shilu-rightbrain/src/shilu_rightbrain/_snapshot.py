"""Snapshot-bound candidate selection. No database or file access."""
from dataclasses import dataclass
from datetime import UTC
from ._query_session import PROOF_FIELDS, EvidenceChanged, _Pinned, _same
from ._turn_window import _prefix
from .packetizer import _header
from .privacy import sanitize_evidence

@dataclass(frozen=True)
class Inventory:
    """Time-ordered metadata attested by the host. Every selection still requires an authenticated open."""

    snapshot: tuple
    namespaces: tuple
    known_at: int | None
    generation: object
    total_store_bytes: int
    witnesses: tuple
    complete: bool

def _host_supports(host, attr: str) -> bool:
    seen, cur = set(), host
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        for obj in (cur, getattr(cur, "reader", None)):
            if obj is not None and type(val := getattr(obj, attr, None)) is bool:
                return val
        cur = getattr(cur, "host", None)
    return False

def _validate_track2_frame(frame, *, start: int, prev_total: int | None, seen_keys: set, key_fn, was_filtered: bool = False):
    page, filtered = frame["evidence"], was_filtered or frame.get("boundary_filtered") is True
    exhausted = frame.get("exhausted")
    EvidenceChanged.when(type(exhausted) is not bool, "invalid exhausted flag")
    nxt = frame.get("next_start")
    if nxt is not None and (type(nxt) is not int or not start < nxt <= 100_000 or (not page and not filtered)):
        raise EvidenceChanged("invalid scan pagination")
    for row in page:
        k = key_fn(row)
        EvidenceChanged.when(k in seen_keys, "duplicate scan row")
        seen_keys.add(k)
    if filtered:
        EvidenceChanged.when(nxt is not None and exhausted, "contradictory pagination")
        return None, exhausted, nxt, True
    total, end = frame.get("total"), start + len(page)
    EvidenceChanged.when(type(total) is not int or total < 0 or end > total, "invalid total count")
    EvidenceChanged.when(prev_total is not None and total != prev_total, "total drifted during pagination")
    if exhausted:
        EvidenceChanged.when(nxt is not None or end != total, "incomplete exhausted page")
    elif nxt is not None:
        EvidenceChanged.when(nxt != end or nxt >= total, "non-contiguous continuation")
    else:
        truncated = frame.get("reason") == "budget_truncated" and (end >= 100_000 or (not page and start < total))
        EvidenceChanged.when(not truncated, "missing continuation on incomplete page")
    return total, exhausted, nxt, False

def _pages(session, query, limit, fields="outline", **filters):
    seen, start, total, filtered = set(), 0, None, False

    def key(r):
        if fields == "outline" and "last_w" in r:
            last = r["last_w"]
            EvidenceChanged.when(type(last) is not int or not r["w"] <= last < 2**63, "invalid outline endpoint")
            times = [r[k] for k in ("first_occurred_us", "last_occurred_us") if k in r]
            EvidenceChanged.when(any(type(t) is not int for t in times) or times != sorted(times),
                                 "invalid outline times")
            return (r["namespace"], r["source"])
        return r["w"]

    while limit is None or len(seen) < limit:
        count = 64 if limit is None else min(64, limit - len(seen))
        frame = session.request("locate", query=query, limit=count, start=start, fields=fields, kind=1, **filters)
        total, exhausted, nxt, filtered = _validate_track2_frame(
            frame, start=start, prev_total=total, seen_keys=seen, key_fn=key, was_filtered=filtered)
        yield frame["evidence"], total, exhausted
        if nxt is None:
            break
        start = nxt

class DeepSession(_Pinned):
    call_limit = 8192

    def __init__(self, host, namespaces, known_at, stamp, check):
        super().__init__(host, namespaces, known_at)
        self.stamp, self.guard = stamp, check
        self.records, self.identities = {}, {}

    def request(self, op, **kwargs):
        self.guard()
        frame = super().request(op, **kwargs)
        EvidenceChanged.when(self.unknown_after_erasure, "erasure during investigation")
        for row in frame["evidence"]:
            identity = _same(row)
            EvidenceChanged.when(self.identities.setdefault(row["w"], identity) != identity, "inconsistent proof")
        return frame

    def revalidate(self, proofs):
        """Fail closed even on a host which silently drops a denied ID."""
        for row in self.batches(proofs, 8, "missing delivery proof"):
            _prefix(row)
            EvidenceChanged.when(any(row.get(k) != proofs[row["w"]][k] for k in PROOF_FIELDS), "changed delivery proof")

    def originals(self, ids):
        # Keep the projection local to this pin. Authenticate split captures on each use.
        missing = [w for w in ids if w not in self.records or w not in self.opened or self.opened[w].get("capture")]
        opened = self.open(missing) if missing else ()
        for r in opened:
            w = r["w"]
            if w not in self.records and (text := sanitize_evidence(r["text"])).strip():
                self.records[w] = dict(w=w, date=_header(r, UTC), actor=sanitize_evidence(r["actor"]), text=text,
                                       source=r.get("source"), revision=r.get("revision"),
                                       occurred_from=r.get("occurred_from"), offset=r.get("offset") or 0)
        return {w: self.records[w] for w in ids if w in self.records and w in self.opened}

    def inventory(self, generation, *, strict=False):
        provider = getattr(self.host, "deep_inventory", None)
        receipt = provider() if callable(provider) else None
        if not isinstance(receipt, Inventory) or receipt.complete is not True:
            return None
        if (receipt.snapshot == self.stamp and receipt.generation == generation
                and receipt.namespaces == tuple(self.bounds["namespaces"])
                and receipt.known_at == self.bounds.get("known_at")
                and type(receipt.total_store_bytes) is int and receipt.total_store_bytes >= 0):
            return receipt
        EvidenceChanged.when(strict, "invalid scope inventory")

    def small(self, generation, seed_ids, max_bytes=250_000):
        receipt = self.inventory(generation)
        if not receipt or receipt.total_store_bytes > max_bytes:
            return None
        ids = receipt.witnesses
        EvidenceChanged.when((not isinstance(ids, tuple) or len(ids) > receipt.total_store_bytes
                              or any(type(w) is not int or not 0 < w < 2**63 for w in ids) or len(set(ids)) != len(ids)), "invalid inventory")
        EvidenceChanged.when(not set(seed_ids) <= set(ids), "incomplete inventory")
        self.call_limit += len(ids)
        records = self.originals(ids)
        EvidenceChanged.when(sum(self.identities[w][-2] for w in ids) != receipt.total_store_bytes, "inventory size drift")
        return records

    def _page_locate(self, query, limit, fields, capability, **filters):
        if not _host_supports(self.host, capability):
            return [], 0, False
        rows, total, exhausted = [], None, True
        for page, total, exhausted in _pages(self, query, limit, fields, **filters):
            rows.extend(r for r in page if r["w"] not in self.excluded)
        count = len(rows) if total is None else total
        return rows[:limit], count, exhausted and len(rows) >= count

    def outline(self, query="", limit=64, **filters):
        return self._page_locate(query, limit, "outline", "supports_outline", **filters)

    def scan(self, query, limit=240, *, collapse="revision_chain", **filters):
        return self._page_locate(query, limit, "index", "supports_scan", order="scan", collapse=collapse, **filters)
