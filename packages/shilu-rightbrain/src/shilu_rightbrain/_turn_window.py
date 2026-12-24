"""Read adjacent original turns only through a pinned native window."""

from hashlib import sha256

from ._query_session import EvidenceChanged
from .evidence_set import SpanSession
from .signals import current_original

RADIUS = 4
CENTERS = 3
_ROUTE = (
    "domain_id", "scope", "cwd_root", "session_tag", "topic_tag",
    "session_id", "topic_id", "meeting_id", "thread_id", "topic",
)


def _group(row):
    ns, source, revision = (row.get(k) for k in ("namespace", "source", "revision"))
    if (not all(type(v) is str and v.strip() for v in (ns, source))
            or type(revision) is not int or revision <= 0):
        raise EvidenceChanged("missing turn identity")
    return ns, source, revision


def _route(row):
    return tuple(row.get(k) for k in _ROUTE)


def _check_index(hit, row):
    if (_group(hit) != _group(row)
            or any(hit.get(k) != row.get(k) for k in ("w", "quote_sha256", "total_bytes"))
            or any(k in hit and hit[k] != row.get(k) for k in _ROUTE)):
        raise EvidenceChanged("turn index mismatch")


def verify_turn(probe, row):
    SpanSession.final_probe(row, [probe])
    if _route(probe) != _route(row) or probe.get("capture") != row.get("capture"):
        raise EvidenceChanged("turn boundary changed")


def _window(session, center, radius):
    start, size = 0, 2 * radius + 1
    rows = {}
    while True:
        frame = session.request(
            "open", witness=center, before=radius, after=radius,
            length=8, limit=size, start=start,
        )
        page = frame["evidence"]
        if not page or len(page) > size - start:
            raise EvidenceChanged("invalid turn page")
        for row in page:
            w = row["w"]
            if w in rows or w >= 2**63:
                raise EvidenceChanged("invalid turn coordinate")
            try:
                raw = bytes.fromhex(row["bytes_hex"]) if "bytes_hex" in row else row["text"].encode()
            except (AttributeError, KeyError, TypeError, ValueError):
                raise EvidenceChanged("invalid turn bytes") from None
            if (row.get("offset") != 0 or row.get("length") != len(raw)
                    or not 0 < len(raw) <= 8 or sha256(raw).hexdigest() != row.get("range_sha256")
                    or type(row.get("kind")) is not int or row["kind"] != 1
                    or row.get("derived") is not False or not current_original(row)
                    or any(row.get(k, False) is not False for k in
                           ("challenged", "stale", "revoked", "superseded", "erased", "head_erased", "unknown_after_erasure"))):
                raise EvidenceChanged("invalid turn proof")
            rows[w] = row
        following = frame.get("next_start")
        if following is None:
            break
        if type(following) is not int or following != len(rows) or following >= size:
            raise EvidenceChanged("invalid turn pagination")
        start = following
    if center not in rows:
        raise EvidenceChanged("missing window anchor")
    return rows


def adjacent(rows, w, direction):
    if w + direction in rows:
        return w + direction
    # Only the pinned native window may attest a run of layout witnesses.
    for right, row in rows.items():
        left = row.get("layout_after")
        if type(left) is int and left in rows and left < right:
            if direction == 1 and left == w:
                return right
            if direction == -1 and right == w:
                return left
    return None


def neighbors(session, hit, probes, receipt, radius=RADIUS):
    """Return only contiguous, native-linked turns. A gap closes that direction."""
    center = hit["w"]
    links = hit.get("context_ws", [])
    if (type(links) is not list or len(links) > 2
            or any(type(w) is not int or not 0 < w < 2**63 for w in links)):
        raise EvidenceChanged("invalid turn links")
    if not links:
        return []
    if center in links or len({w < center for w in links}) != len(links):
        raise EvidenceChanged("ambiguous turn links")
    # A previous pinned window may already prove the entire one-hop link.
    # Never infer a longer path from a union of separate windows.
    if radius == 1 and center in probes and all(w in probes for w in links):
        rows = {w: probes[w] for w in (center, *links)}
    else:
        rows = _window(session, center, radius)
    anchor = rows[center]
    _check_index(hit, anchor)
    group = _group(anchor)
    # Native context links may skip layout-only (kind 3) witnesses.
    # An arbitrary missing ID without a pinned link is still a wall.
    live = {(-1 if w < center else 1): w for w in links}
    allowed = []
    for distance in range(radius + 1):
        for direction in ((-1, 1) if distance else (0,)):
            if direction and direction not in live:
                continue
            w = live[direction] if direction else center
            if distance > 1:
                w = adjacent(rows, w, direction)
                live[direction] = w
            row = rows.get(w)
            if (not row or (distance == 1 and w not in links)
                    or _group(row) != group or _route(row) != _route(anchor)):
                live.pop(direction, None)
                continue
            if w in probes:
                _check_index(probes[w], row)
            if w in session.opened:
                verify_turn(row, session.opened[w])
            probes[w] = row
            if distance:
                allowed.append(w)
    if receipt is not None:
        receipt.append({"center": center, "radius": radius, "neighbors": allowed,
                        "excluded": len(rows) - len(allowed) - 1})
    return allowed
