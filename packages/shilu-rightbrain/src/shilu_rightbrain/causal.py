"""Request-local, advisory-only retrieval for a resolved entity and topic."""
import re
from ._coord_select import select_coordinates, witness_ids
from ._query_session import EvidenceChanged, disclosure
from ._snapshot import _pages
from ._validation import EXTERNAL_CHANNELS, require
from ._originals import _Originals
def _literal(value):
    require(type(value) is str and value.strip() and re.search(r"\w", value), "empty anchor")
    # Native full text may match any token. Require both full phrases on the original.
    term, edge = value.strip().casefold(), r"[a-z0-9_\-]"
    left = f"(?<!{edge})" if re.match(edge, term[0]) else r"(?<![-_])"
    right = f"(?!{edge})" if re.match(edge, term[-1]) else r"(?![-_])"
    return re.compile(left + re.escape(term) + right).search

def _clock(row):
    occurred, observed = row["event"]
    t = occurred if occurred is not None else (observed or None)
    EvidenceChanged.when(t is not None and type(t) is not int, "invalid event time")
    return t

def superseding(entity, text):
    """Conservative retrieval hint only. Accept a complete affirmative subject/predicate clause."""
    if entity.upper() in {"SLA", "KPI", "ROI", "FAQ", "SOP", "QA"}: return False
    subject = entity.strip().casefold()
    for clause in re.split(r"[.!。！;；\n]", text.casefold()):
        # Parse affirmative declaratives only. A title, modal, markup, subordinate
        # clause or a second subject cannot occupy a required grammatical slot.
        clause = clause.strip()
        if not clause.startswith(subject): continue
        tail = clause[len(subject):]
        if tail in ("已废止", "废止原规定"): return True
        if not tail.startswith(" "): continue
        match tail.split():
            case ["is" | "was", "revoked" | "superseded"]: return True
            case ["revokes" | "supersedes", "its", *modifiers, "rule" | "policy"]:
                if modifiers in ([], ["old"], ["previous"]): return True
    return False

def _scoped(rows, matchers, supplement=None):
    matches, about = matchers
    for row in rows:
        text = row["text"].casefold()
        if matches(text) and (about(text) or supplement and superseding(supplement, text)): yield row

def _timeline(session, entity, matchers, *, after=None, anchor_w=None):
    # Native chronological scan and open use the same occurred/observed clock.
    filters, seen = {} if after is None else {"time_from": after + 1}, set()
    for page, _, complete in _pages(session, entity, None, "index", order="scan", collapse="revision_chain", **filters):
        ids = [r["w"] for r in page if anchor_w is None or r["w"] == anchor_w]
        for row in _scoped(session.read(ids), matchers, entity if after is not None else None):
            if row["w"] in seen: continue
            seen.add(row["w"])
            t = _clock(row)
            if t is not None and (after is None or t > after): yield t, row
    EvidenceChanged.when(not complete, "incomplete entity scan")

def _neighbors(session, chosen, room):
    """Only a pinned index hit can authorize an adjacent turn, including across append revisions."""
    targets, candidates = {}, []
    for r in chosen.values():
        for w in (r["w"]-1, *(r["parts"][-1]+i for i in (1, 2, 3))):
            if w > 0 and w not in chosen: targets.setdefault(w, []).append(r)
    session.empty_scan = True
    for page, _, _ in _pages(session, "", None, "index", order="scan", collapse="revision_chain"):
        ids = [r["w"] for r in page if r["w"] in targets and 0 < r["total_bytes"] <= room
               and session.channels[r["w"]].strip().casefold() not in EXTERNAL_CHANNELS]
        for row in session.read(ids):
            if _clock(row) is None or any(session.channels[w].strip().casefold() in EXTERNAL_CHANNELS for w in row["parts"]): continue
            for anchor in targets.get(row["w"], ()):
                same = session.opened[anchor["w"]]["source"] == session.opened[row["w"]]["source"]
                if not same and row.get("speaker") not in ("user", "assistant"): continue
                if _clock(anchor) is not None and abs(_clock(row) - _clock(anchor)) <= 3600_000_000:
                    candidates.append((not same, row))
    for _, row in sorted(candidates, key=lambda pair: pair[0]): yield row

def _pack(session, first, later, base, budget, selector, focus):
    # Reserve the newest authoritative update at actual UTF-8 cost before B0 and optional context.
    def priority_key(r):
        source = session.opened[r["w"]]
        signed = source.get("authority", 0)
        approved = type(signed) is int and signed > 0 and source.get("draft", False) is False and not r.get("relay") and source.get("origin_channel", "").strip().casefold() not in EXTERNAL_CHANNELS
        return not approved, not approved and r["actor"] != first["actor"], -_clock(r)
    priority = sorted(later, key=priority_key)
    chosen = {r["w"]: r for r in [first, *priority[:1]]}
    room = budget - sum(r["total_bytes"] for r in chosen.values())
    if room < 0: return []
    def add(rows):
        nonlocal room
        for row in rows:
            if row["w"] not in chosen and row["total_bytes"] <= room:
                chosen[row["w"]], room = row, room - row["total_bytes"]
    add(base)
    optional = [r for r in priority if r["w"] not in chosen]
    if selector is not None and room and sum(r["total_bytes"] for r in optional) > room:
        # The selector may see the latest turn but cannot evict it.
        candidates = [priority[0], *optional]
        ids = select_coordinates(focus, candidates, selector, budget=room + priority[0]["total_bytes"], stats={}, guard=lambda: session.verify([first]))
        by_w = {r["w"]: r for r in optional}
        optional = [by_w[w] for w in ids if w in by_w]
    add(optional)
    if room: add(_neighbors(session, chosen, room))
    return sorted(chosen.values(), key=lambda row: _clock(row) or 0)

def causal_advice(reader, entity, topic, generate, *, namespace, actor, anchor_w=None, budget=16_000, selector=None, base_rows=()):
    """Generate a draft from chronological provenance-bearing originals and rank-ordered baseline IDs."""
    require(type(actor) is str and actor.strip() and actor != "unknown", "resolved actor required")
    require(anchor_w is None or type(anchor_w) is int and anchor_w > 0, "invalid anchor")
    require(type(budget) is int and 0 < budget <= 16_000, "invalid packet budget")
    matchers = _literal(entity), _literal(topic)
    baseline = [r.get("w") if type(r) is dict else r for r in base_rows]
    baseline, session = witness_ids(baseline), _Originals(reader, namespace)
    for t, first in _timeline(session, entity, matchers, anchor_w=anchor_w):
        if first["actor"] == actor: break
    else: return None
    later = [row for _, row in _timeline(session, entity, matchers, after=t)]
    base = list(_scoped(session.read(baseline), matchers))
    packet = _pack(session, first, later, base, budget, selector, f"{entity} {topic}")
    if not packet: return None
    ids = [r["w"] for r in packet]
    # Discard selector output apart from IDs. Authenticate again on the original pin.
    rows = reader.open(ids, namespace=namespace, stamp=session.stamp)
    EvidenceChanged.when(rows != packet, "changed packet")
    result = generate(tuple(dict(disclosure(r), w=r["w"], text=r["text"]) for r in rows))
    require(type(result) is dict and result.keys() <= {"draft", "auto_execute"}
            and result.get("auto_execute", False) is False and type(result.get("draft")) is str, "advisory draft only")
    return session.finish(rows, dict(draft=result["draft"], selected_w=ids, derived_bytes_to_reader=0))
