"""Authenticated, bounded native reads shared by lexical and episode retrieval."""
from datetime import UTC, datetime
from .privacy import audience_reference, sanitize_evidence
from ._validation import digest_hex, quarantined, redact_quarantined
from ._primitives import original_metadata, live_original, sha
PROOF_FIELDS = ("namespace", "source", "revision", "quote_sha256")

class EvidenceChanged(RuntimeError):
    """No mixed-epoch or partially authenticated packet may be returned."""
    @staticmethod
    def when(condition, message):
        if condition: raise EvidenceChanged(message)

class _Advance(EvidenceChanged):
    def __init__(self, stamp):
        super().__init__("head moved during query")
        self.stamp = stamp

def capture_ids(row):
    """Validate coordinates before expanding any capture, including a PDF."""
    if not (capture := row.get("capture")): return range(row["w"], row["w"] + 1)
    try: first, count = map(int, capture.split(":"))
    except (AttributeError, ValueError): raise EvidenceChanged("invalid capture") from None
    EvidenceChanged.when(not (0 < first <= row["w"] < first + count <= 2**63 and count > 1), "invalid capture coordinates")
    return range(first, first + count)

def disclosure(row):
    """Only fields bound by native open. Relay status includes parent-only links."""
    fields = ("speaker", "origin_channel", "forward_origin", "observed_us")
    data = {k: row[k] for k in fields if row.get(k) not in (None, "", "unknown")}
    data["actor"] = row.get("actor") or row.get("author_class") or row.get("author") or "unknown"
    if (stamp := row.get("event_us", row.get("occurred_from"))) is not None: data["occurred_from"] = stamp
    if row.get("relay") or any(x is not None for x in _edge(row)) or data.get("forward_origin") not in (None, "direct", "none"): data["relay"] = True
    return data
def _edge(row): return row.get("parent_wid"), row.get("parent_source")
def verified_bytes(row, read_next, *, chunk_size=4096, max_parts=32, require_progress=False):
    """Authenticate each range, its binding, and the concatenated original."""
    raw, part, total = bytearray(), row, row["total_bytes"]
    for index in range(max_parts):
        chunk = checked_range(part, len(raw))
        EvidenceChanged.when(part.get("kind") != row.get("kind") or _same(part) != _same(row) or _edge(part) != _edge(row), "changed identity")
        raw.extend(chunk)
        if require_progress or "complete" in part or "next_offset" in part:
            done = len(raw) == total
            expected, progress = None if done else len(raw), part.get("next_offset")
            EvidenceChanged.when(part.get("complete") is not done or "next_offset" not in part
                                 or type(progress) is not type(expected) or progress != expected, "invalid continuation")
        if len(raw) >= total or index + 1 == max_parts: break
        part = read_next(len(raw), min(chunk_size, total - len(raw)))
    EvidenceChanged.when(len(raw) != total or sha(raw) != row["quote_sha256"], "unverified quote")
    return raw

def checked_range(row, offset):
    EvidenceChanged.when(quarantined(row), "quarantined range")
    try: raw = bytes.fromhex(row["bytes_hex"]) if "bytes_hex" in row else row["text"].encode()
    except (AttributeError, KeyError, TypeError, ValueError): raise EvidenceChanged("invalid evidence bytes") from None
    EvidenceChanged.when((not raw or row.get("offset") != offset or row.get("length") != len(raw)
                          or sha(raw) != row.get("range_sha256")), "invalid evidence range")
    return raw

def batch_prefix(ids, sizes, length):
    batch, room = [], 4800
    for w in ids[:6]:
        cost = min(sizes.get(w, length), length) + 850
        if batch and cost > room: break
        room -= cost
        batch.append(w)
    return batch

class _Session:
    max_bytes, max_capture_parts = 65536, 16
    require_progress = upgrade_captures = capture_upgraded = False
    def __init__(self, host, namespaces, known_at):
        self.host, self.bounds = host, {}
        if isinstance(namespaces, (str, bytes)): raise TypeError("namespace list required")
        if namespaces is not None: self.bounds["namespaces"] = list(namespaces)
        if known_at is not None: self.bounds["known_at"] = known_at
        self.stamp, self.calls, self.channels, self.origins, self.events = None, 0, {}, {}, {}
        self.opened, self.excluded, self._parts, self.sizes = {}, {}, {}, {}
        self.unknown_after_erasure, self.conflict = False, False
    def request(self, op, **kwargs):
        if self.stamp is not None: kwargs["cursor"] = self.stamp[0]
        self.calls += 1
        frame = self.host.internal(op, **self.bounds, **kwargs)
        stamp = (frame.get("cursor"), frame.get("revocation_epoch"), frame.get("searchable_s"))
        EvidenceChanged.when(not (isinstance(stamp[0], str) and stamp[0] and all(type(x) is int and x >= 0 for x in stamp[1:])), "missing head")
        if self.stamp is not None and self.stamp != stamp:
            root, epoch, seq = self.stamp
            if stamp[1] == epoch and stamp[2] > seq and stamp[0] != root: raise _Advance(stamp)
            raise EvidenceChanged("snapshot revoked or changed")
        self.stamp = stamp
        EvidenceChanged.when(frame.get("reason") == "blocked_by_policy_or_conflict", "access or snapshot changed")
        rows = frame.get("evidence")
        EvidenceChanged.when(not isinstance(rows, list), "invalid evidence")
        EvidenceChanged.when((op == "locate" or "start" in kwargs) and frame.get("reason") == "budget_truncated"
                             and (not rows or frame.get("next_start") is None), "incomplete pagination")
        self.conflict |= frame.get("conflict") is True
        self.unknown_after_erasure |= frame.get("unknown_after_erasure") is True
        for row in rows:
            EvidenceChanged.when((not isinstance(row, dict) or type(row.get("w")) is not int or row["w"] <= 0), "invalid witness")
            if quarantined(row):
                w = row["w"]
                self.excluded[w] = "quarantined"
                cached = self.opened.pop(w, None) or self._parts.pop(w, None)
                self.unknown_after_erasure = True
                EvidenceChanged.when(cached is not None or row.get("offset", 0), "revoked during read")
            elif op == "open":
                origin = disclosure(row), _edge(row), row.get("capture"), _same(row), row.get("authority"), row.get("draft")
                EvidenceChanged.when(self.origins.setdefault(row["w"], origin) != origin, "actor changed or provenance drift")
            w, total = row["w"], row.get("total_bytes")
            if "occurred_from" in row and "observed_us" in row:
                event = row.get("occurred_from"), row.get("observed_us")
                EvidenceChanged.when(self.events.setdefault(w, event) != event, "event clock changed")
            channel = row.get("origin_channel", "")
            EvidenceChanged.when(type(channel) is not str or self.channels.setdefault(w, channel) != channel, "origin channel changed")
            self.conflict |= row.get("conflict") is True
            if type(total) is int and total > 0: self.sizes[w] = total
            if type(total) is int and total > self.max_bytes:
                EvidenceChanged.when(w in self.opened or w in self._parts or row.get("offset", 0), "changed length")
                self.excluded[w] = "length"
            if row.get("kind") == 3:
                # A legacy memo may point directly to a derived layout witness.
                # Never serve it as a source, or as a companion in a capture.
                if op == "open" and row.get("derived") is True: self.excluded[w] = "derived"
                else:
                    EvidenceChanged.when(op != "open" or type(row["kind"]) is not int or row.get("derived") is not False
                                         or row.get("instruction_authority") != "none" or not _live_meta(row), "unbound capture")
            EvidenceChanged.when(("namespaces" in self.bounds and row.get("namespace") not in self.bounds["namespaces"]), "out of scope")
        return redact_quarantined(frame) if self.unknown_after_erasure else frame
    def locate(self, query, limit, **kwargs):
        return [r for r in self.locate_index_paginated(query, limit, **kwargs) if r["w"] not in self.excluded]
    def lane(self, grants, query, limit, **filters):
        child = _Session(self.host, grants, self.bounds.get("known_at"))
        child.stamp = self.stamp
        hits = child.locate(query, limit, **filters)
        expected = {r["w"]: r["quote_sha256"] for r in hits}
        rows = child.open(list(expected))
        EvidenceChanged.when(any(r["quote_sha256"] != expected[r["w"]] for r in rows), "lane original changed")
        self.calls += child.calls
        self.unknown_after_erasure |= child.unknown_after_erasure
        self.conflict |= child.conflict
        return rows
    def locate_index_paginated(self, query, limit, *, collapse="revision_chain", kind=1, pages=None, **kwargs):
        result, start, page_size = [], 0, min(64, limit)
        if kind is not None: kwargs["kind"] = kind
        while len(result) < limit and pages != 0:
            if pages is not None: pages -= 1
            frame = self.request("locate", query=query, limit=page_size, start=start, fields="index", collapse=collapse, **kwargs)
            result.extend(frame["evidence"][:limit - len(result)])
            if token := frame.get("next_page_token"): kwargs["page_token"] = token
            next_start = frame.get("next_start")
            if next_start is None: break
            EvidenceChanged.when((type(next_start) is not int or not start < next_start <= 1024
                                  or (not frame["evidence"] and frame.get("boundary_filtered") is not True)), "invalid pagination")
            start = next_start
        return result[:limit]
    def check_cached(self, ids):
        """A cached relay also depends on the current, pinned native denial epoch."""
        linked = {}
        for w in ids:
            if (prior := self.opened.get(w)) is not None:
                EvidenceChanged.when(quarantined(prior), "revoked cached body")
                if "parent_wid" in prior or "parent_source" in prior: linked[w] = prior
        for probe in self.batches(linked, 8, "relay unavailable"):
            prior = linked[probe["w"]]
            EvidenceChanged.when(_same(probe) != _same(prior) or _edge(probe) != _edge(prior)
                                 or not prior["text"].encode().startswith(checked_range(probe, 0)), "relay changed")
    def open(self, ids):
        ids = tuple(ids)
        self.check_cached(ids)
        self._load(ids)
        # Authenticate whole split captures because even a private opening tag may straddle witnesses.
        checked = set()
        for w in ids:
            if w in checked or w in self.excluded or w in self._parts: continue
            row = self.opened[w]
            if capture := row.get("capture"):
                self._check_capture(row, capture)
                if w in self.opened: checked.update(capture_ids(row))
        return [self.opened[w] for w in ids if w in self.opened and self.opened[w].get("kind") == 1 and w not in self.excluded]
    def _check_capture(self, row, capture):
        ids, limit = capture_ids(row), self.max_capture_parts
        if self.upgrade_captures and limit == 16 and 16 < len(ids) <= 256:
            self.capture_upgraded, limit = True, 64 if len(ids) <= 64 else 256
        if len(ids) > limit:
            self.excluded[row["w"]] = "capture_limit"
            del self.opened[row["w"]]
            return
        self._load(ids)
        reasons = [self.excluded[w] for w in ids if w in self.excluded]
        EvidenceChanged.when("derived" in reasons, "unbound capture")
        EvidenceChanged.when(any(r not in ("length", "non_text") for r in reasons), "incomplete capture")
        parts = [self.opened.get(w) or self._parts[w] for w in ids if w not in self.excluded]
        for part in parts:
            EvidenceChanged.when((any(part.get(k) != row.get(k) for k in ("source", "revision", "namespace", "domain_id"))
            or part.get("kind") not in (1, 3) or not (part.get("capture") == capture or part["kind"] == 3 and part.get("capture") is None)), "unbound capture")
        if self.capture_upgraded:
            EvidenceChanged.when(self.unknown_after_erasure or any(not live_original(p) or p.get("derived") is not False
                                 or p.get("instruction_authority", "none") != "none" for p in parts), "unsafe capture")
        body = "".join(part["text"] for part in parts)
        if reasons or sanitize_evidence(body) != body:
            for w in ids:
                self.excluded.setdefault(w, reasons[0] if reasons else "private")
                self.opened.pop(w, None)
                self._parts.pop(w, None)
    def batches(self, ids, length, error):
        pending = list(ids)
        while pending:
            batch = batch_prefix(pending, self.sizes, length) if pending[0] in self.sizes else pending[:6]
            frame = self.request("open", witnesses=batch, length=length)
            if not frame["evidence"] and frame.get("reason") == "budget_truncated":
                frame = self.request("open", witness=batch[0], length=length)
            rows = frame["evidence"]
            EvidenceChanged.when(not rows or [r["w"] for r in rows] != batch[:len(rows)], error)
            yield from rows
            del pending[:len(rows)]
    def _load(self, ids):
        pending = dict.fromkeys(w for w in ids if w not in self.opened and w not in self._parts and w not in self.excluded)
        for row in self.batches(pending, 4096, "missing or reordered witnesses"):
            if row["w"] not in self.excluded and (full := self.complete(row)) is not None:
                cache = self._parts if row.get("kind") == 3 else self.opened
                cache[row["w"]] = full
    def complete(self, row):
        wid, total = row["w"], row["total_bytes"]
        EvidenceChanged.when(type(total) is not int or not 1 <= total <= self.max_bytes, "unsupported witness length")
        def read_next(offset, length):
            frame = self.request("open", witness=wid, offset=offset, length=length)
            EvidenceChanged.when(len(frame["evidence"]) != 1, "incomplete witness")
            return frame["evidence"][0]
        # A host can cap every reply at the native 1 KiB default.
        raw = verified_bytes(row, read_next, require_progress=self.require_progress, max_parts=total if self.require_progress else 64)
        try: text = raw.decode()
        except UnicodeDecodeError:
            self.excluded[wid] = "non_text"
            return None
        result = dict(row, text=text, offset=0, length=total, complete=True, next_offset=None, range_sha256=row["quote_sha256"],
                      actor=row.get("actor") or "unknown", forward_origin=row.get("forward_origin") or "unknown", audience_ref=audience_reference(row))
        result.pop("bytes_hex", None)
        # Do not use the import timestamp as a calendar anchor.
        stamp = row.get("occurred_from")
        try:
            if type(stamp) is int and abs(stamp) >= 10**14:
                datetime.fromtimestamp(stamp / 1e6, UTC)
                return result
        except (OSError, ValueError, OverflowError): pass
        if stamp is not None: result["event_us"] = stamp
        result["occurred_from"] = None
        return result
def _live_meta(row): return live_original({k: v for k, v in row.items() if k not in ("offset", "length", "total_bytes")})
class _BoundedSession(_Session):
    """Pinned, whole-record retrieval. Never relax scope or retry a denied read."""
    max_bytes = 8192
    def __init__(self, host, namespaces, known_at):
        super().__init__(host, namespaces, known_at)
        grants = self.bounds.get("namespaces")
        EvidenceChanged.when((not grants or not set(grants).issubset(host.namespaces)
            or type(known_at) is not int or not 0 < known_at <= host.known_at or type(host.valid_at) is not int or host.valid_at <= 0), "invalid read scope")
        self.stamp = tuple(host.stamp)
        EvidenceChanged.when((len(self.stamp) != 3 or not isinstance(self.stamp[0], str) or not self.stamp[0]
                              or any(type(n) is not int or n < 0 for n in self.stamp[1:]) or self.stamp[2] < known_at), "invalid pinned head")
        self.bounds["valid_at"] = host.valid_at
        self.identities = {}
    def request(self, op, **kwargs):
        EvidenceChanged.when(self.calls >= 256, "read limit exceeded")
        frame = super().request(op, **kwargs)
        for row in frame["evidence"]:
            w, identity = row["w"], tuple(row.get(k) for k in (*PROOF_FIELDS, "total_bytes", "kind"))
            EvidenceChanged.when(self.identities.setdefault(w, identity) != identity, "inconsistent witness identity")
            if (type(row.get("kind")) is not int or row["kind"] not in (1, 3)
                  or type(row.get("source")) is not str or not row["source"].strip() or type(row.get("revision")) is not int or row["revision"] <= 0 or not _live_meta(row)
                  or row.get("instruction_authority", "none") != "none" or (op == "open" and (row.get("derived") is not False or "instruction_authority" not in row))):
                self.excluded[w] = "unsafe"
            elif type(row.get("total_bytes")) is not int or row["total_bytes"] <= 0: self.excluded[w] = "length"
            EvidenceChanged.when(w in self.excluded and (w in self.opened or row.get("offset", 0)), "eligibility changed during read")
        return frame
_CALLS = 128

def _same(row):
    return tuple(row.get(k) for k in ("namespace", "source", "revision", "domain_id", "w", "total_bytes", "quote_sha256", "origin_channel"))

class _Pinned(_Session):
    empty_scan, call_limit = False, _CALLS
    def request(self, op, **kwargs):
        EvidenceChanged.when(self.calls >= self.call_limit, "native call bound exceeded")
        frame = super().request(op, **kwargs)
        for row in frame["evidence"]:
            if quarantined(row): continue
            empty = (self.empty_scan and op == "locate" and kwargs.get("order") == "scan"
                     and row.get("total_bytes") == 0 and row.get("quote_sha256") == sha(b""))
            EvidenceChanged.when((type(row.get("revision")) is not int or row["revision"] <= 0
                                  or row["w"] >= 2**63 or (row.get("kind") != 3 and not original_metadata(row)) or (op == "open" and row.get("derived") is not False)
                                  or row.get("instruction_authority", "none") != "none" or type(row.get("total_bytes")) is not int
                                  or (row["total_bytes"] <= 0 and not empty) or not digest_hex(row.get("quote_sha256"))), "expected a live original")
        return frame
    def check(self, question):
        from ._turn_window import verify_turn
        if not self.opened:
            self.locate(question, 1)
            return
        w, original = next(iter(self.opened.items()))
        rows = self.request("open", witness=w, length=8)["evidence"]
        EvidenceChanged.when(len(rows) != 1 or _same(original) != _same(rows[0]), "changed proof")
        verify_turn(rows[0], original)

class _Scoped(_BoundedSession):
    check = _Pinned.check
