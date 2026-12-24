"""Authenticated, bounded native reads shared by lexical and episode retrieval."""

import hashlib
import re
from datetime import UTC, datetime

from .privacy import audience_reference
from .signals import current_original, live_original


class EvidenceChanged(RuntimeError):
    """No mixed-epoch or partially authenticated packet may be returned."""


class _Advance(EvidenceChanged):
    def __init__(self, stamp):
        super().__init__("head moved during query")
        self.stamp = stamp


class _Session:
    def __init__(self, host, namespaces, known_at):
        self.host = host
        self.bounds = {}
        if isinstance(namespaces, (str, bytes)):
            raise TypeError("namespace list required")
        if namespaces is not None:
            self.bounds["namespaces"] = list(namespaces)
        if known_at is not None:
            self.bounds["known_at"] = known_at
        self.stamp = None
        self.opened = {}
        self.excluded = {}
        self.calls = 0
        self.unknown_after_erasure = False
        self.conflict = False

    def request(self, op, **kwargs):
        if self.stamp is not None:
            kwargs["cursor"] = self.stamp[0]
        self.calls += 1
        frame = self.host.internal(op, **self.bounds, **kwargs)
        stamp = (frame.get("cursor"), frame.get("revocation_epoch"), frame.get("searchable_s"))
        if not (isinstance(stamp[0], str) and stamp[0] and all(type(x) is int and x >= 0 for x in stamp[1:])):
            raise EvidenceChanged("missing head")
        if self.stamp is not None and self.stamp != stamp:
            root, epoch, seq = self.stamp
            if stamp[1] == epoch and stamp[2] > seq and stamp[0] != root:
                raise _Advance(stamp)
            raise EvidenceChanged("snapshot revoked or changed")
        self.stamp = stamp
        if frame.get("reason") == "blocked_by_policy_or_conflict":
            raise EvidenceChanged("access or snapshot changed")
        rows = frame.get("evidence")
        if not isinstance(rows, list):
            raise EvidenceChanged("invalid evidence")
        self.conflict |= frame.get("conflict") is True
        self.unknown_after_erasure |= frame.get("unknown_after_erasure") is True
        for row in rows:
            if (not isinstance(row, dict) or type(row.get("w")) is not int or row["w"] <= 0):
                raise EvidenceChanged("invalid witness")
            if (row.get("head_erased") is True or row.get("unknown_after_erasure") is True):
                self.unknown_after_erasure = True
            if ("namespaces" in self.bounds and row.get("namespace") not in self.bounds["namespaces"]):
                raise EvidenceChanged("out of scope")
        return frame

    def locate(self, query, limit, **kwargs):
        result = []
        start = 0
        while len(result) < limit:
            frame = self.request(
                "locate", query=query, limit=limit - len(result), start=start, fields="index",
                collapse="revision_chain", kind=1, **kwargs,
            )
            result.extend(frame["evidence"])
            next_start = frame.get("next_start")
            if next_start is None:
                break
            if (type(next_start) is not int or not start < next_start <= 1024 or not frame["evidence"]):
                raise EvidenceChanged("invalid pagination")
            start = next_start
        return result[:limit]

    def open(self, ids):
        self._load(ids)
        # A witness can begin inside a private block, even in the middle of
        # its opening tag. Authenticate the complete split capture first.
        for w in ids:
            if w in self.excluded:
                continue
            row = self.opened[w]
            if capture := row.get("capture"):
                self._check_capture(row, capture)
        return [self.opened[w] for w in ids if w not in self.excluded]

    def _check_capture(self, row, capture):
        from .privacy import _PRIVATE_TAG
        try:
            first, count = map(int, capture.split(":"))
        except (AttributeError, ValueError):
            raise EvidenceChanged("invalid capture") from None
        if not (0 < first <= row["w"] < first + count <= 2**63 and count > 1):
            raise EvidenceChanged("invalid capture coordinates")
        if count > 16:
            self.excluded[row["w"]] = "capture_limit"
            del self.opened[row["w"]]
            return
        ids = range(first, first + count)
        self._load(ids)
        if any(w in self.excluded for w in ids):
            raise EvidenceChanged("incomplete capture")
        for w in ids:
            part = self.opened[w]
            if any(part.get(k) != row.get(k) for k in ("source", "revision", "namespace", "domain_id")):
                raise EvidenceChanged("unbound capture")
            same_kind = part.get("kind") == row.get("kind") and part.get("capture") == row.get("capture")
            structured_companion = (
                row.get("kind") == 1
                and part.get("kind") == 3
                and part.get("derived") is False
                and part.get("capture") in (None, row.get("capture"))
            )
            if not (same_kind or structured_companion):
                raise EvidenceChanged("unbound capture")
        # Never manufacture a partial quote or pass a private sibling to a planner.
        if _PRIVATE_TAG.search("".join(self.opened[w]["text"] for w in ids)):
            for w in ids:
                self.excluded[w] = "private"
                del self.opened[w]

    def _load(self, ids):
        pending = list(dict.fromkeys(w for w in ids if w not in self.opened and w not in self.excluded))
        while pending:
            batch = pending[:6]
            frame = self.request("open", witnesses=batch, length=4096)
            rows = frame["evidence"]
            if not rows or [r["w"] for r in rows] != batch[: len(rows)]:
                raise EvidenceChanged("missing or reordered witnesses")
            for row in rows:
                if row["w"] not in self.excluded:
                    full = self.complete(row)
                    if full is not None:
                        self.opened[row["w"]] = full
            del pending[: len(rows)]

    def complete(self, row):
        wid = row["w"]
        total = row["total_bytes"]
        if type(total) is not int or not 1 <= total <= 65536:
            raise EvidenceChanged("unsupported witness length")
        raw = bytearray()
        part = row
        for _ in range(32):
            chunk = (
                part.get("text", "").encode()
                if "bytes_hex" not in part
                else bytes.fromhex(part["bytes_hex"])
            )
            if (
                not chunk or part.get("offset") != len(raw) or part.get("length") != len(chunk)
                or part.get("w") != wid or part.get("quote_sha256") != row["quote_sha256"]
                or hashlib.sha256(chunk).hexdigest() != part.get("range_sha256")
            ):
                raise EvidenceChanged("invalid evidence range")
            raw.extend(chunk)
            if len(raw) >= total:
                break
            frame = self.request("open", witness=wid, offset=len(raw), length=min(4096, total - len(raw)))
            if len(frame["evidence"]) != 1:
                raise EvidenceChanged("incomplete witness")
            part = frame["evidence"][0]
        if len(raw) != total or hashlib.sha256(raw).hexdigest() != row["quote_sha256"]:
            raise EvidenceChanged("unverified quote")
        result = dict(
            row, text=raw.decode(), offset=0, length=total, range_sha256=row["quote_sha256"],
            actor=row.get("actor") or "unknown", forward_origin=row.get("forward_origin") or "unknown",
            audience_ref=audience_reference(row),
        )
        result.pop("bytes_hex", None)
        # Do not use the import timestamp as a calendar anchor.
        stamp = row.get("occurred_from")
        if type(stamp) is not int or abs(stamp) < 10**14:
            stamp = None
        else:
            try:
                datetime.fromtimestamp(stamp / 1e6, UTC)
            except (OSError, ValueError, OverflowError):
                stamp = None
        result["occurred_from"] = stamp
        return result


class _BoundedSession(_Session):
    """Pinned, whole-record retrieval. Never relax scope or retry a denied read."""

    def __init__(self, host, namespaces, known_at):
        super().__init__(host, namespaces, known_at)
        grants = self.bounds.get("namespaces")
        if (not grants or not set(grants).issubset(host.namespaces)
                or type(known_at) is not int or not 0 < known_at <= host.known_at
                or type(host.valid_at) is not int or host.valid_at <= 0):
            raise EvidenceChanged("invalid read scope")
        self.stamp = tuple(host.stamp)
        if (len(self.stamp) != 3 or not isinstance(self.stamp[0], str) or not self.stamp[0]
                or any(type(n) is not int or n < 0 for n in self.stamp[1:]) or self.stamp[2] < known_at):
            raise EvidenceChanged("invalid pinned head")
        self.bounds["valid_at"] = host.valid_at
        self.identities = {}

    def complete(self, row):
        try:
            return super().complete(row)
        except UnicodeDecodeError:
            # Only after both the native ranges and the whole quote verified.
            self.excluded[row["w"]] = "non_text"
            return None

    def request(self, op, **kwargs):
        if self.calls >= 256:
            raise EvidenceChanged("read limit exceeded")
        frame = super().request(op, **kwargs)
        for row in frame["evidence"]:
            w = row["w"]
            identity = tuple(row.get(k) for k in (
                "namespace", "source", "revision", "quote_sha256", "total_bytes", "kind"
            ))
            if self.identities.setdefault(w, identity) != identity:
                raise EvidenceChanged("inconsistent witness identity")
            # Partial ranges have their own geometry. Apply liveness to the
            # metadata here, then verify every byte in complete().
            meta = {k: v for k, v in row.items() if k not in ("offset", "length", "total_bytes")}
            total = row.get("total_bytes")
            if type(total) is not int or not 0 < total <= 8192:
                self.excluded[w] = "length"
            elif (type(row.get("kind")) is not int or row["kind"] != 1
                  or type(row.get("source")) is not str or not row["source"].strip()
                  or type(row.get("revision")) is not int or row["revision"] <= 0 or not live_original(meta)
                  or row.get("instruction_authority", "none") != "none"
                  or (op == "open" and (row.get("derived") is not False
                                        or "instruction_authority" not in row))):
                self.excluded[w] = "unsafe"
            if w in self.excluded and (w in self.opened or row.get("offset", 0)):
                raise EvidenceChanged("eligibility changed during read")
        return frame

    def locate(self, query, limit, **kwargs):
        hits = super().locate(query, limit, **kwargs)
        return [row for row in hits if row["w"] not in self.excluded]


_CALLS = 128


def _same(row):
    return tuple(row.get(k) for k in (
        "namespace", "source", "revision", "domain_id", "w", "total_bytes", "quote_sha256"
    ))


class _Pinned(_Session):
    def request(self, op, **kwargs):
        if self.calls >= _CALLS:
            raise EvidenceChanged("native call bound exceeded")
        frame = super().request(op, **kwargs)
        for row in frame["evidence"]:
            if (
                type(row.get("revision")) is not int or row["revision"] <= 0
                or row["w"] >= 2**63 or type(row.get("kind")) is not int or row.get("kind") != 1
                or not current_original(row) or any(row.get(k, False) is not False for k in (
                    "challenged", "derived", "revoked", "stale", "erased", "superseded", "head_erased", "unknown_after_erasure"
                )) or (op == "open" and row.get("derived") is not False)
                or row.get("instruction_authority", "none") != "none" or type(row.get("total_bytes")) is not int
                or not 0 < row["total_bytes"] <= 65536 or not isinstance(row.get("quote_sha256"), str)
                or not re.fullmatch("[0-9a-f]{64}", row["quote_sha256"])
            ):
                raise EvidenceChanged("expected a live original")
        return frame

    def check(self, question):
        from ._turn_window import verify_turn

        if not self.opened:
            self.locate(question, 1)
            return
        w, original = next(iter(self.opened.items()))
        rows = self.request("open", witness=w, length=8)["evidence"]
        if len(rows) != 1 or _same(original) != _same(rows[0]):
            raise EvidenceChanged("changed proof")
        verify_turn(rows[0], original)


class _Scoped(_BoundedSession):
    check = _Pinned.check
