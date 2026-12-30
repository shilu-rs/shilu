"""Ephemeral whole-turn reads pinned through generation and release."""
from time import perf_counter
from ._coord_select import witness_ids
from ._primitives import encode, live_original, read_sigma
from ._read_boundary import _pin
from ._turn_window import _route
from ._query_session import EvidenceChanged, capture_ids, disclosure
from ._snapshot import DeepSession
from ._validation import require
from .privacy import sanitize_evidence
class _Originals(DeepSession):
    """All reads, including post-generation verification, share one native cursor."""
    def __init__(self, reader, namespace, stamp=None):
        require(type(namespace) is str and namespace in reader.namespaces, "namespace outside grant")
        super().__init__(reader, [namespace], None, stamp, lambda: None)
    def read(self, ids):
        rows, seen = [], set()
        for hit in self.open(ids):
            # Native import may split a single turn into multiple witnesses.
            parts = tuple(capture_ids(hit))
            if parts[0] in seen or not all(w in self.opened for w in parts): continue
            seen.add(parts[0])
            first = self.opened[parts[0]]
            EvidenceChanged.when(any(disclosure(self.opened[w]) != disclosure(first) for w in parts), "inconsistent turn")
            text = "".join(self.opened[w]["text"] for w in parts)
            if sanitize_evidence(text) == text:
                rows.append(dict(disclosure(first), w=parts[0], actor=first["actor"], parts=parts, text=text,
                                 total_bytes=len(text.encode()), proofs=tuple(self.identities[w] for w in parts), event=(first.get("event_us", first.get("occurred_from")), first.get("observed_us"))))
        return rows
    def verify(self, rows): self.revalidate({w: self.opened[w] for row in rows for w in row["parts"]})
    def finish(self, rows, pending):
        try: self.verify(rows)
        except EvidenceChanged:
            pending.clear()
            raise
        return pending

def _groups(session, ids, pair):
    """Authenticate full captures before pairing adjacent roles in the same session."""
    rows = session.open(ids)
    EvidenceChanged.when(len(rows) != len(ids), "unavailable original")
    groups, prior, seen = [], {}, set()
    for row in rows:
        turn = tuple(capture_ids(row))
        if turn[0] in seen: continue
        seen.add(turn[0])
        for w in turn:
            part = session.opened.get(w)
            EvidenceChanged.when(not part or not live_original(part) or _route(part) != _route(row)
                                 or part["actor"] != row["actor"] or sanitize_evidence(part["text"]) != part["text"]
                                 or type(part["actor"]) is not str or sanitize_evidence(part["actor"]) != part["actor"], "unsafe capture")
        key = row["namespace"], row["source"], _route(row)
        index = prior.pop(key, None)
        if index is not None and row["actor"] == "assistant":
            groups[index] += turn
        else:
            if row["actor"] == "user": prior[key] = len(groups)
            groups.append(turn)
    return groups if pair else [(w,) for w in ids]

def multi_round_read(host, witnesses, *, task, follow_up, namespaces, stamp, max_bytes=262_144, max_rounds=2, known_at=None, binding=None):
    """Explicit RFC 001 delta reads on one grant, with no chapter planner."""
    require(type(task) is str and task in ("mab", "beam", "doc", "halumem", "multi_hop"), "multi-round forbidden for task")
    require(type(max_rounds) is int and 2 <= max_rounds <= 4, "invalid round cap")
    require(type(max_bytes) is int and max_bytes > 0 and not isinstance(namespaces, (str, bytes)), "invalid bounds")
    grants, stamp, _, guard = _pin(dict(snapshot=stamp, text=""), namespaces, known_at, binding)
    session = DeepSession(host, grants, known_at, stamp, guard)
    session.max_capture_parts = 4096
    def live():
        session.request("locate", fields="index", query="", start=0, limit=1, kind=1)
        guard()
    def line(row): return encode(dict(disclosure(row), w=row["w"], text=row["text"])) + b"\n"
    started, ids = perf_counter(), witness_ids(witnesses)
    require(ids, "empty seed")
    seen, delivered, packet, counters = set(), {}, bytearray(), 0
    for rounds in range(max_rounds + 1):
        start, fresh = len(packet), [w for w in ids if w not in seen]
        for group in _groups(session, fresh, task == "beam"):
            seen.update(group)
            lines = {w: line(session.opened[w]) for w in group}
            if len(packet) + sum(map(len, lines.values())) > max_bytes: continue
            for row in session.batches(group, 4096, "missing selected original"):
                w, current = row["w"], session.complete(row)
                EvidenceChanged.when(not current or _route(current) != _route(session.opened[w]) or line(current) != lines[w], "changed delivery")
                packet.extend(lines[w])
                delivered[w] = current
        require(delivered, "byte budget cannot fit seed")
        live()
        if rounds == max_rounds or len(packet) == max_bytes: break
        action = follow_up(packet[start:].decode())
        live()
        if action is None: break
        require(type(action) is dict and len(action) == 1, "invalid follow-up")
        key, value = next(iter(action.items()))
        if key == "selected_w":
            require(type(value) is list and len(value) <= 64, "invalid witness list")
            ids = witness_ids(value)
        else:
            require(key in ("query", "counter_query") and type(value) is str and value.strip() and len(value.encode()) <= 4096, "invalid evidence query")
            counters += key == "counter_query"
            ids = [r["w"] for r in session.locate(value, 64, collapse="none")]
    requested = list(session.opened)
    return dict(read_sigma=read_sigma(requested, requested, requested, delivered), text=packet.decode(),
                selected_ws=list(delivered), packed_original_bytes=len(packet), stamp=stamp, derived_bytes_to_reader=0,
                elapsed_ms=(perf_counter() - started) * 1000, rounds=rounds, counter_searches=counters)
