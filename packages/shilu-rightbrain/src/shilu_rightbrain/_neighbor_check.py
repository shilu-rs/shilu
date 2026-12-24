"""Directory-local availability of ordinary neighbors, without opening full turns."""

import codecs
import re

from ._query_session import EvidenceChanged
from ._turn_window import CENTERS, RADIUS, _group, _prefix, _route, _window, adjacent, verify_turn
from .privacy import sanitize_evidence as sanitize_capture_text
from .signals import live_original


class _Limit(Exception):
    """A partial window is never evidence."""


class _Budget:
    def __init__(self, session):
        self.session = session
        self.remaining = 2 * CENTERS

    @property
    def unknown_after_erasure(self):
        return self.session.unknown_after_erasure

    def request(self, op, **kwargs):
        if not self.remaining:
            raise _Limit
        self.remaining -= 1
        return self.session.request(op, **kwargs)


def _usable(session, row):
    w = row["w"]
    if w in session.excluded or row.get("instruction_authority", "none") != "none":
        return False
    # The native session enforces grants and any stricter per-host length cap.
    total = row.get("total_bytes")
    quote = row.get("quote_sha256")
    if total == row["length"] and row["range_sha256"]!=quote:
        raise EvidenceChanged("invalid complete window digest")
    if (type(total) is not int or not row["length"] <= total <= 65536
            or type(quote) is not str or not re.fullmatch("[0-9a-f]{64}", quote)
            or not live_original({k: v for k, v in row.items()
                                  if k not in ("length", "total_bytes")})):
        return False
    original = session.opened.get(w)
    if original is not None:
        verify_turn(row, original)
        if not live_original(original) or original.get("instruction_authority", "none") != "none":
            return False
        text = original["text"]
    elif "bytes_hex" in row:
        try:
            # A valid short probe may stop inside a UTF-8 code point.
            raw = bytes.fromhex(row["bytes_hex"])
            text, _ = codecs.utf_8_decode(raw, "strict", len(raw) == total)
        except UnicodeDecodeError:
            return False
    else:
        text = row["text"]
    return bool(sanitize_capture_text(text).strip())


def _possible(session, center, delivered):
    """Use cached boundaries only to rule out probes, never to grant a turn."""
    anchor = session.opened[center]
    group, route = _group(anchor), _route(anchor)
    for step in (-1, 1):
        for distance in range(1, RADIUS + 1):
            w = center + step * distance
            if not 0 < w < 2**63 or w in session.excluded:
                break
            row = session.opened.get(w)
            if row is not None and (_group(row) != group or _route(row) != route):
                break
            if w not in delivered:
                return True
    return False


def _unread(session, rows, center, delivered):
    anchor = rows[center]
    if not _usable(session, anchor):
        return []
    group, route = _group(anchor), _route(anchor)
    found = set()
    for step in (-1, 1):
        w = center
        for _ in range(RADIUS):
            w = adjacent(rows, w, step)
            row = rows.get(w)
            if (not row or _group(row) != group or _route(row) != route
                    or not _usable(session, row)):
                break
            if w not in delivered:
                found.add(w)
    return [w for w in rows if w in found]


_PREVIEW = {"length", "text", "bytes_hex", "range_sha256"}


def _merge_window_proof(existing, incoming):
    """Overlapping windows may spend different byte budgets on the same original."""
    def exact(value):
        if isinstance(value, dict):
            return {k: exact(v) for k, v in value.items()}
        if isinstance(value, list):
            return [exact(v) for v in value]
        return type(value), value

    def metadata(row):
        return {k: exact(v) for k, v in row.items() if k not in _PREVIEW}

    try:
        if (metadata(existing) != metadata(incoming)
                or any(type(r.get("length")) is not int or type(r.get("offset")) is not int
                       or ("text" in r) == ("bytes_hex" in r) for r in (existing, incoming))):
            raise ValueError
        left, right = _prefix(existing), _prefix(incoming)
        if len(left) < len(right):
            existing, left, right = incoming, right, left
        if not left.startswith(right):
            raise ValueError
        return existing
    except (EvidenceChanged, TypeError, ValueError, AttributeError, RecursionError):
        raise EvidenceChanged("changed window proof") from None


def eligible(session, ids: list[int], delivered: set[int], *, proofs=None) -> dict[int, list[int]]:
    """Probe at most three centers and six native pages in directory order.

    Absence is conservative. Never combine windows, promote probes to full
    opens, or suppress native proof/snapshot failures. Endings are separate.
    """
    budget = _Budget(session)
    result = {}
    probes = 0
    for w in dict.fromkeys(ids[:12]):
        if probes >= CENTERS or not budget.remaining:
            break
        if type(w) is not int or w not in session.opened or w in session.excluded:
            continue
        if not _possible(session, w, delivered):
            continue
        probes += 1
        try:
            rows = _window(budget, w, RADIUS)
        except _Limit:
            break
        unseen = _unread(session, rows, w, delivered)
        if unseen:
            if proofs is not None:
                for i in unseen:
                    proofs[i] = _merge_window_proof(proofs[i], rows[i]) if i in proofs else rows[i]
            result[w] = unseen
    return result
