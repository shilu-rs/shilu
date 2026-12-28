"""Read adjacent original turns only through a pinned native window."""
from ._query_session import EvidenceChanged, checked_range
from .signals import original_metadata, live_original

RADIUS, CENTERS = 4, 3
_ID = ("namespace", "source", "revision", "quote_sha256", "total_bytes", "domain_id")
_ROUTE = ("domain_id", "scope", "cwd_root", "session_tag", "topic_tag",
          "session_id", "topic_id", "meeting_id", "thread_id", "topic")

def _group(row):
    ns, source, revision = (row.get(k) for k in ("namespace", "source", "revision"))
    if (not all(type(v) is str and v.strip() for v in (ns, source)) or type(revision) is not int or revision <= 0):
        raise EvidenceChanged("missing turn identity")
    return ns, source, revision

def _route(row):
    return tuple(row.get(k) for k in _ROUTE)

def _check_index(hit, row):
    EvidenceChanged.when((_group(hit) != _group(row) or any(hit.get(k) != row.get(k) for k in ("w", "quote_sha256", "total_bytes"))
                          or any(k in hit and hit[k] != row.get(k) for k in _ROUTE)), "turn index mismatch")

def _prefix(row):
    raw = checked_range(row, 0)
    EvidenceChanged.when(len(raw) > 8, "invalid final probe")
    return raw

def verify_turn(probe, row):
    # The native eight-byte probe may end inside a UTF-8 code point.
    raw = _prefix(probe)
    EvidenceChanged.when((any(probe.get(k) != row.get(k) for k in (*_ID, "w", "kind", "derived", "capture"))
                          or any(type(probe.get(k)) is not int for k in ("w", "revision", "kind", "total_bytes", "offset", "length"))
                          or probe.get("instruction_authority", "none") != row.get("instruction_authority", "none")
                          or not row["text"].encode().startswith(raw)
                          or not live_original(dict(probe, text=row["text"], length=row["length"]))), "invalid final probe")
    EvidenceChanged.when(_route(probe) != _route(row), "turn boundary changed")

def _window(session, center, radius, *, pages=None):
    start, size = 0, 2 * radius + 1
    rows = {}
    while True:
        if pages is not None and next(pages, None) is None:
            return None  # A partial window is never evidence.
        frame = session.request("open", witness=center, before=radius, after=radius, length=8, limit=size, start=start)
        page = frame["evidence"]
        EvidenceChanged.when(not page or len(page) > size - start, "invalid turn page")
        for row in page:
            w = row["w"]
            EvidenceChanged.when(w in rows or w >= 2**63, "invalid turn coordinate")
            _prefix(row)
            EvidenceChanged.when(row.get("derived") is not False or not original_metadata(row), "invalid turn proof")
            rows[w] = row
        following = frame.get("next_start")
        if following is None:
            break
        EvidenceChanged.when(type(following) is not int or following != len(rows) or following >= size, "invalid turn pagination")
        start = following
    EvidenceChanged.when(center not in rows, "missing window anchor")
    return rows

def adjacent(rows, w, direction):
    if w + direction in rows:
        return w + direction
    # Only the pinned native window may attest a run of layout witnesses.
    for right, row in rows.items():
        left = row.get("layout_after")
        if type(left) is int and left in rows and left < right:
            if (left if direction == 1 else right) == w:
                return right if direction == 1 else left
    return None

def neighbors(session, hit, probes, radius):
    """Return only contiguous, native-linked turns. A gap closes that direction."""
    center, links = hit["w"], hit.get("context_ws", [])
    EvidenceChanged.when((type(links) is not list or len(links) > 2 or any(type(w) is not int or not 0 < w < 2**63 for w in links)), "invalid turn links")
    if not links:
        return []
    EvidenceChanged.when(center in links or len({w < center for w in links}) != len(links), "ambiguous turn links")
    # Reuse only complete one-hop links. Never combine windows into a longer path.
    if radius == 1 and center in probes and all(w in probes for w in links):
        rows = {w: probes[w] for w in (center, *links)}
    else:
        rows = _window(session, center, radius)
    anchor = rows[center]
    _check_index(hit, anchor)
    group = _group(anchor)
    # Only native context links may bridge layout gaps.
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
            if (not row or (distance == 1 and w not in links) or _group(row) != group or _route(row) != _route(anchor)):
                live.pop(direction, None)
                continue
            if w in probes:
                _check_index(probes[w], row)
            if w in session.opened:
                verify_turn(row, session.opened[w])
            probes[w] = row
            if distance:
                allowed.append(w)
    return allowed
