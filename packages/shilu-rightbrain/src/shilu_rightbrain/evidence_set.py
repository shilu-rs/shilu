"""Snapshot-local selection of authenticated, whole UTF-8 ranges.

The caller owns the pinned session and must check its head before delivery.
Bind opens, never index excerpts. Partial proofs are compared byte for byte
with that same authorized open, even after removal from the delivery set.
"""

import json
from copy import deepcopy
from hashlib import sha256
from itertools import groupby

from ._query_session import EvidenceChanged, _Session
from .episode_periods import sanitize_capture_text
from .packetizer import _ordered, _render, _tokens, route_query
from .signals import live_original

PROOF = (
    "w",
    "offset",
    "length",
    "total_bytes",
    "quote_sha256",
    "range_sha256",
    "supporting_ws",
)
_ID = ("namespace", "source", "revision", "quote_sha256", "total_bytes", "domain_id")
_SCOPE = ("cursor", "revocation_epoch", "searchable_s", "domain_id")


def proof(row):
    return {key: row[key] for key in (*PROOF, *_UNIT) if key in row}


def _verify(row, parent):
    if not isinstance(row, dict) or not isinstance(row.get("text"), str):
        raise EvidenceChanged("expected UTF-8 evidence")
    if any(type(row.get(k)) is not int for k in PROOF[:4]):
        raise EvidenceChanged("invalid coordinates")
    start, length, total = row["offset"], row["length"], row["total_bytes"]
    try:
        raw = row["text"].encode()
    except UnicodeError as exc:
        raise EvidenceChanged("invalid text") from exc
    if (
        not 0 < row["w"] < 2**63
        or not 0 <= start < start + length <= total <= 65536
        or len(raw) != length
        or sha256(raw).hexdigest() != row.get("range_sha256")
        or type(row.get("kind")) is not int
        or row["kind"] != 1
        or row.get("derived", parent is None) is not False
    ):
        raise EvidenceChanged("invalid or ineligible range")
    # Reapply the original liveness contract to the full bound text with
    # this frame's flags. Only range geometry differs from the full open.
    full = (
        row
        if parent is None
        else dict(row, text=parent["text"], offset=0, length=total)
    )
    if not live_original(full):
        raise EvidenceChanged("ineligible original")
    if parent is None:
        if length != total or row.get("quote_sha256") != row["range_sha256"]:
            raise EvidenceChanged("a verified full open is required")
    elif (
        any(row.get(k) != parent.get(k) for k in _ID)
        or parent["text"].encode()[start : start + length] != raw
    ):
        raise EvidenceChanged("range disagrees with original")


class _BoundSpan(dict):
    """Carry the full source in memory only, outside the serializable row."""


def span_row(full_row, offset, length):
    """Slice a complete authorized open by UTF-8 byte offset and length."""
    _verify(full_row, None)
    if (
        type(offset) is not int
        or type(length) is not int
        or not 0 <= offset < offset + length <= full_row["length"]
    ):
        raise EvidenceChanged("invalid span bounds")
    raw = full_row["text"].encode()[offset : offset + length]
    try:
        text = raw.decode()
    except UnicodeError as exc:
        raise EvidenceChanged("span splits UTF-8") from exc
    row = _BoundSpan(
        full_row,
        text=text,
        offset=offset,
        length=length,
        range_sha256=sha256(raw).hexdigest(),
    )
    row.parent = full_row
    return row


def _interval(row):
    return row["offset"], row["offset"] + row["length"]


def _key(row):
    return row["w"], *_interval(row)


class EvidenceSet:
    def __init__(self, max_bytes=16000, timezone_name="UTC"):
        if type(max_bytes) is not int or not 0 <= max_bytes <= 65536:
            raise ValueError("invalid byte budget")
        self.max_bytes = max_bytes
        self.timezone_name = timezone_name
        self._parents = {}
        self._stamp = {}
        self._selected = []
        self._frames = {}
        self._used = 0

    def bind(self, full_row):
        _verify(full_row, None)
        prior = self._parents.get(full_row["w"])
        if prior and any(prior.get(k) != full_row.get(k) for k in _ID):
            raise EvidenceChanged("original changed")
        self._check_scope(full_row)
        if prior is None:
            self._parents[full_row["w"]] = deepcopy(dict(full_row))

    def _check_scope(self, row):
        stamp = {k: row[k] for k in _SCOPE if k in row}
        if any(k in self._stamp and self._stamp[k] != v for k, v in stamp.items()):
            raise EvidenceChanged("mixed snapshots")
        self._stamp.update(stamp)

    def verified(self, row):
        """Reconstruct from trusted metadata. Never take labels from a slice."""
        if isinstance(row, _BoundSpan):
            self.bind(row.parent)
        if not isinstance(row, dict) or type(row.get("w")) is not int:
            raise EvidenceChanged("invalid witness")
        if row["w"] not in self._parents:
            self.bind(row)
        original = self._parents[row["w"]]
        _verify(row, original)
        self._check_scope(row)
        for text in (original["text"], row["text"]):
            if not text.strip() or sanitize_capture_text(text) != text:
                return None
        clean = dict(original, instruction_authority="none", supporting_ws=[row["w"]])
        for key in (
            "content",
            "excerpt",
            "quote",
            "bytes_hex",
            "neighbors",
            "_rendered_override",
            "_also_in",
        ):
            clean.pop(key, None)
        for key in ("offset", "length", "range_sha256", "text"):
            clean[key] = row[key]
        return deepcopy(clean)

    @property
    def rows(self):
        return deepcopy(_ordered(sorted(self._selected, key=_key)))

    def render(self):
        return "\n".join(self._frames[_key(r)] for r in self.rows)

    def candidates(self, rows, epoch):
        """Recheck every parent before handing any member to the planner."""
        groups, blocked = {}, set()
        for i, row in enumerate(rows):
            if epoch is not None and row.get("revocation_epoch", epoch) != epoch:
                raise EvidenceChanged("revocation changed")
            groups.setdefault(row.get("_span_group", i), []).append(row)
        checked = []
        for index, group in groups.items():
            parts = self._parts(group)
            if not parts:
                blocked.update(str(r["w"]) for r in group)
            for part in parts:
                part["_span_group"] = index
                checked.append(part)
        return checked, blocked

    def _parts(self, group):
        if not group:
            return []
        items = [self.verified(row) for row in group]
        if None in items:
            return []
        if len(group) > 1 or "span_start" in group[0] or "span_end" in group[0]:
            _check_unit(group)
            for row, item in zip(group, items, strict=True):
                item.update({k: row[k] for k in _UNIT})
                item["supporting_ws"] = [r["w"] for r in group]
        return items

    def add_group(self, group):
        items = self._parts(group)
        if not items:
            return False
        old = self._selected, self._used, self._frames.copy()
        for item in items:
            if not self._commit(set(), item):
                self._selected, self._used, self._frames = old
                return False
        return True

    def _commit(self, remove, row):
        kept = [r for r in self._selected if _key(r) not in remove]
        size = self._used - sum(len(self._frames[k].encode()) + 1 for k in remove)
        if remove and not kept:
            size = 0
        if row is not None:
            a, b = _interval(row)
            if any(
                r["w"] == row["w"] and r["offset"] < b and _interval(r)[1] > a
                for r in kept
            ):
                return False
            if remove == {_key(row)}:
                return False
            frame = _render(row, self.timezone_name)
            size += len(frame.encode()) + bool(kept)
            if size > self.max_bytes:
                return False
            kept.append(row)
        for k in remove:
            del self._frames[k]
        if row is not None:
            self._frames[_key(row)] = frame
        self._used = size
        self._selected = kept
        return True

    def add(self, row):
        return self.add_group([row])

    def _targets(self, w):
        return {
            _key(r)
            for r in self._selected
            if type(w) is int and w in r["supporting_ws"]
        }

    def remove(self, w):
        targets = self._targets(w)
        return bool(targets) and self._commit(targets, None)

    def replace(self, w, row):
        items = self._parts([row])
        targets = self._targets(w)
        return bool(items and targets) and self._commit(targets, items[0])

    def expand(self, row):
        items = self._parts([row])
        if not items:
            return False
        item = items[0]
        if any(
            item["w"] in r["supporting_ws"] and len(r["supporting_ws"]) > 1
            for r in self._selected
        ):
            return False
        a, b = _interval(item)
        targets = {k for k in self._targets(item["w"]) if a <= k[1] and k[2] <= b}
        return bool(targets) and self._commit(targets, item)

    def coverage(self, question):
        """Lexical diagnostics only. No fact or answer is inferred."""
        from .query import _focus, global_intent

        wanted = _focus(question, None)
        rows = self._selected
        covered = wanted.intersection(t for r in rows for t in _tokens(r["text"]))
        sources = {(r.get("namespace"), r.get("source") or r["w"]) for r in rows}
        witnesses = {r["w"] for r in rows}
        missing = wanted - covered
        route = route_query(question)
        sufficient = bool(
            covered
            and not missing
            and route != "enumeration"
            and not global_intent(question)
        )
        if route == "temporal" and not any(r.get("occurred_from") for r in rows):
            sufficient = False
        return {
            "covered": sorted(covered),
            "missing": sorted(missing),
            "sufficient": sufficient,
            "used_bytes": self._used,
            "remaining_bytes": self.max_bytes - self._used,
            "sources": len(sources),
            "witnesses": len(witnesses),
        }


_UNIT = ("u", "unit_offset", "span_start", "span_end")


def _check_unit(rows):
    first = rows[0]
    pos = first.get("span_start")
    previous = None
    for row in rows:
        if (
            any(type(row.get(k)) is not int for k in _UNIT)
            or row["u"] <= 0
            or any(
                first.get(k) != row.get(k)
                for k in (
                    "namespace",
                    "source",
                    "revision",
                    "u",
                    "span_start",
                    "span_end",
                )
            )
            or row["unit_offset"] != pos
            or row["offset"] > pos
            or (
                previous is not None
                and (
                    row["w"] <= previous["w"]
                    or row["offset"] != 0
                    or previous["offset"] + previous["length"]
                    != previous["total_bytes"]
                )
            )
        ):
            raise EvidenceChanged("inconsistent parent sequence")
        pos += row["length"]
        previous = row
    if pos != first["span_end"]:
        raise EvidenceChanged("incomplete parent sequence")


class SpanSession(_Session):
    """Account compact JSON disclosure separately from final framed bytes."""

    planning_bytes = pages = 0
    limited = False

    def request(self, op, **kwargs):
        if self.calls >= 512:
            raise EvidenceChanged("planning call bound exceeded")
        frame = super().request(op, **kwargs)
        size = len(
            json.dumps(frame, ensure_ascii=False, separators=(",", ":")).encode()
        )
        if size > 6000 or len(frame["evidence"]) > 64:
            raise EvidenceChanged("frame exceeds disclosure limit")
        if frame.get("conflict") is True:
            raise EvidenceChanged("conflicting read")
        self.planning_bytes += size
        return frame

    @staticmethod
    def final_probe(original, rows):
        # The short final open may end mid-codepoint. Compare the raw prefix.
        if len(rows) != 1:
            raise EvidenceChanged("missing final probe")
        part = rows[0]
        try:
            raw = (
                bytes.fromhex(part["bytes_hex"])
                if "bytes_hex" in part
                else part["text"].encode()
            )
        except (AttributeError, TypeError, ValueError, KeyError):
            raise EvidenceChanged("invalid probe bytes") from None
        if (
            any(part.get(k) != original.get(k) for k in (*_ID, "w", "kind", "derived", "capture"))
            or any(type(part.get(k)) is not int for k in ("w", "revision", "kind", "total_bytes", "offset", "length"))
            or part.get("instruction_authority", "none") != original.get("instruction_authority", "none")
            or part.get("offset") != 0
            or part.get("length") != len(raw)
            or not 0 < len(raw) <= 8
            or not original["text"].encode().startswith(raw)
            or part.get("range_sha256") != sha256(raw).hexdigest()
            or not live_original(
                dict(part, text=original["text"], length=original["length"])
            )
        ):
            raise EvidenceChanged("invalid final probe")

    def groups(self, query, ids, length):
        while ids:
            batch, ids = ids[:32], ids[32:]
            page = {"start": 0}
            while True:
                if self.pages >= 24:
                    self.limited = True
                    return
                frame = self.request(
                    "open",
                    query=query,
                    witnesses=batch,
                    kind=1,
                    length=length,
                    budget=6000,
                    limit=64,
                    **page,
                )
                self.pages += 1
                if not isinstance(frame.get("exhausted"), bool):
                    raise EvidenceChanged("missing range continuation state")
                for _, group in groupby(
                    frame["evidence"],
                    key=lambda r: (r.get("u"), r.get("span_start"), r.get("span_end")),
                ):
                    parts = list(group)
                    if not any(r["w"] in batch for r in parts):
                        raise EvidenceChanged("unrelated parent sequence")
                    yield parts
                start = frame.get("next_start")
                if start is None:
                    if not frame["exhausted"] and not frame.get("budget_exhausted"):
                        raise EvidenceChanged("missing range page")
                    self.limited |= not frame["exhausted"]
                    break
                token = frame.get("next_page_token")
                if (
                    frame["exhausted"]
                    or type(start) is not int
                    or start <= page["start"]
                    or not frame["evidence"]
                    or not isinstance(token, str)
                    or not token
                ):
                    raise EvidenceChanged("invalid range continuation")
                page = {"start": start, "page_token": token}

    def select_ranges(self, query, originals, evidence):
        """Keep short originals intact. Demand native ranges for long hits."""
        length = min(384, max(32, evidence.max_bytes - 72))
        for row in originals:
            evidence.bind(row)
        ids = [r["w"] for r in originals if r["length"] > length]
        groups, crossing = {}, set()
        for group in self.groups(query, ids, length):
            for parent in self.open([r["w"] for r in group]):
                evidence.bind(parent)
            parts = evidence._parts(group)
            if not parts:
                continue
            _check_unit(parts)
            groups[tuple(map(_key, parts))] = parts
            if len(parts) > 1:
                crossing.update(r["w"] for r in parts)
        for row in originals:
            # A local hit is an alternative to its parent, not a mandatory
            # lossy rewrite. Cross-block hits must remain indivisible.
            if row["w"] not in crossing:
                groups[(_key(row),)] = [row]
        return [
            dict(row, _span_group=i)
            for i, group in enumerate(groups.values())
            for row in group
        ]
