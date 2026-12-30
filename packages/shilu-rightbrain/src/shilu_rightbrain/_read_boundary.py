"""Query-local event-time view over an attested native snapshot."""
import json, re
from datetime import UTC, datetime, timedelta
from ._query_session import EvidenceChanged, _Pinned, _Scoped, _same
from ._turn_window import _prefix
from ._validation import witness_id, require
from .relative_time import _MONTHS, _MONTH_NUMBERS, _utc_us as _us
_MONTH = r"(" + "|".join(f"{m[:3]}(?:{m[3:]})?" for m in _MONTHS) + r"|sept)\.?"
_DAY, _YEAR = r"(\d{1,2})(?:st|nd|rd|th)?", r"(\d{4})"
_DATE = re.compile(r"(?:\bas[\s-]+of\b|截至到?|截止(?:到|至)?|时间截点|时间截止点|基准日|查询时点|(?=\d{4}年\d{1,2}月\d{1,2}日(?:为止|以前|之前)))"
                   r"\s*[:：]?\s*(?:the\s+)?(?:" + _YEAR + r"\s*[-./年]\s*(\d{1,2})\s*[-./月]\s*" + _DAY + r"日?"
                   + "|" + _MONTH + r"\s+" + _DAY + r",?\s+" + _YEAR + "|" + _DAY + r"\s+(?:of\s+)?" + _MONTH + r",?\s+" + _YEAR
                   + r"|(\d{1,2})[-./](\d{1,2})[-./]" + _YEAR + r")(?!\d)(?:[ T]+(\d{1,2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?(?:Z|[+-]\d{2}:?\d{2})?))?", re.I)

def as_of(question, now):
    """Inclusive local day end, or an explicit instant. Never infer from the task clock."""
    cuts = []
    for m in _DATE.finditer(question):
        if re.search(r"question\s+date\s*[:：]?\s*$", question[:m.start()], re.I): continue
        if m[1]: y, month, day = map(int, m.group(1, 2, 3))
        elif m[4] or m[8]:
            month, y, day = _MONTH_NUMBERS[(m[4] or m[8]).lower()[:3]], int(m[6] or m[9]), int(m[5] or m[7])
        else:
            month, day, y = map(int, m.group(10, 11, 12))
            if month > 12: month, day = day, month
        zone = getattr(now, "tzinfo", None) or UTC
        date = datetime(y, month, day, tzinfo=zone)
        if m[13]:
            clock = re.sub(r"^(\d):", r"0\1:", m[13])
            dt = datetime.fromisoformat(f"{date.date()}T{clock}")
            date = dt if dt.tzinfo else dt.replace(tzinfo=zone)
        else:
            date += timedelta(days=1, microseconds=-1)
        cuts.append(date)
    return min(cuts, default=None)

class _View:
    def __init__(self, host, seed, known, limit):
        self.host, self.limit, self.calls = host, limit, 0
        self.stamp, self.known_at = initial_stamp(seed, known), known
        self.namespaces = seed.get("namespaces", getattr(host, "namespaces", None))
        self.bounded, self.seen = bool(seed.get("bounded")), {}
        if self.bounded:
            self.valid_at = host.valid_at
            self.limit = min(limit, self.valid_at)
            EvidenceChanged.when((self.stamp != tuple(host.stamp) or not set(self.namespaces) <= set(host.namespaces)
                                  or type(known) is not int or not 0 < known <= host.known_at), "changed scope")
    def _request(self, op, grants, **kw):
        EvidenceChanged.when(self.calls >= getattr(self, "call_limit", 256 if self.bounded else 128), "boundary read limit")
        EvidenceChanged.when(self.namespaces is not None and (not grants or not set(grants) <= set(self.namespaces)), "widened scope")
        session = (_Scoped if self.bounded else _Pinned)(self.host, grants, self.known_at)
        EvidenceChanged.when(self.bounded and (session.stamp != self.stamp or self.host.valid_at != self.valid_at), "native pin changed")
        session.stamp = self.stamp
        self.calls += 1
        if hasattr(self, "native_valid_at") and not self.bounded: kw["valid_at"] = self.native_valid_at
        frame = session.request(op, **kw)
        if session.unknown_after_erasure: frame = dict(frame, unknown_after_erasure=True)
        return frame
    def _visible(self, row):
        key = (_same(row), row.get("occurred_from"), row.get("observed_us"))
        EvidenceChanged.when(self.seen.setdefault(row["w"], key) != key, "event identity changed")
        return self.allowed(row["w"])
    def lookup(self, ids, grants):
        pending, flags = list(dict.fromkeys(ids)), {"conflict": False, "unknown_after_erasure": False}
        while pending:
            batch = pending[:6]
            frame = self._request("open", grants, witnesses=batch, length=8)
            rows = frame["evidence"]
            EvidenceChanged.when(not rows or [r["w"] for r in rows] != batch[:len(rows)], "missing or reordered probe")
            for k in flags: flags[k] |= bool(frame.get(k) or any(r.get(k) for r in rows))
            for r in rows:
                raw = _prefix(r)
                EvidenceChanged.when(len(raw) == r["total_bytes"] and r["range_sha256"] != r["quote_sha256"], "invalid timestamp probe")
                self._visible(r)
            del pending[:len(rows)]
        return flags
    def allowed(self, w):
        _, t, observed = self.seen[w]
        in_scope = (observed is None or not hasattr(self, "native_valid_at") or type(observed) is int and observed <= self.native_valid_at)
        return in_scope and type(t) is int and abs(t) >= 10**14 and t <= self.limit
    def internal(self, op, **kw):
        EvidenceChanged.when((op not in ("open", "locate") or kw.pop("cursor", self.stamp[0]) != self.stamp[0]
                              or kw.pop("known_at", self.known_at) != self.known_at), "changed read boundary")
        EvidenceChanged.when(self.bounded and kw.pop("valid_at", self.valid_at) != self.valid_at, "changed validity pin")
        grants = kw.pop("namespaces", self.namespaces)
        if op == "locate" and (kw.get("fields") == "outline" or kw.get("order") == "scan"):
            cur_to = kw.get("time_to")
            kw["time_to"] = min(cur_to, self.limit + 1) if type(cur_to) is int else self.limit + 1
            kw["strict_time"] = True
            # Group only dated turns. An undated first row can hide a source's
            # dated members when the host falls back to the import timestamp.
            if getattr(getattr(self.host, "reader", self.host), "supports_event_only", False): kw["event_only"] = True
        frame = self._request(op, grants, **kw)
        rows = frame["evidence"]
        if op == "locate":
            ids = [w for r in rows for w in (r["w"], r.get("last_w", r["w"]), *r.get("context_ws", ()))]
            EvidenceChanged.when(any(not witness_id(w) for w in ids), "invalid linked witness")
            flags = self.lookup([w for w in ids if w not in self.seen], grants)
            frame = dict(frame, **{k: bool(frame.get(k) or v) for k, v in flags.items()})
            EvidenceChanged.when(any(_same(r) != self.seen[r["w"]][0] for r in rows), "index identity changed")
            kept = [dict(r, context_ws=[w for w in r["context_ws"] if self.allowed(w)])
                    if "context_ws" in r else r for r in rows if self.allowed(r["w"]) and self.allowed(r.get("last_w", r["w"]))]
            if len(kept) != len(rows):
                frame = dict(frame, boundary_filtered=True)
                frame.pop("total", None)
        else:
            kept = []
            for row in rows:
                if self._visible(row): kept.append(row)
                elif kw.get("after") and row["w"] >= kw["witness"]: break
        if op == "open" and len(kept) != len(rows): frame = dict(frame, next_start=None)
        return dict(frame, evidence=kept)

def initial_stamp(seed, known_at):
    stamp = seed.get("snapshot")
    EvidenceChanged.when((type(stamp) not in (tuple, list) or len(stamp) != 3 or type(stamp[0]) is not str or not stamp[0].strip()
                          or any(type(n) is not int or n < 0 for n in stamp[1:])
                          or (known_at is not None and (type(known_at) is not int or not 0 <= known_at <= stamp[2]))), "invalid initial snapshot")
    return tuple(stamp)

def _pin(seed, namespaces, known_at, binding):
    grants = tuple(namespaces)
    require(grants and all(type(g) is str and g for g in grants), "explicit namespace grants required")
    generation = binding() if binding else None
    EvidenceChanged.when(binding and not generation, "missing grant generation")
    require(type(seed.get("text")) is str and len(seed["text"].encode()) <= 16000, "invalid seed")
    stamp = initial_stamp(seed, known_at)
    def guard(): EvidenceChanged.when(binding and binding() != generation, "permission changed")
    return grants, stamp, generation, guard

def prepare(host, question, seed, now, known_at, *, valid_at=None):
    if isinstance(host,_View):
        EvidenceChanged.when(valid_at is not None and host.limit > valid_at, "wider prepared view")
        EvidenceChanged.when(initial_stamp(seed, known_at) != host.stamp or known_at != host.known_at, "changed prepared snapshot")
        return host, seed, host.disclosure
    cut = as_of(question, now)
    if valid_at is not None:
        EvidenceChanged.when(type(valid_at) is not int or valid_at <= 0, "invalid validity cutoff")
        if cut is None or valid_at < _us(cut): cut = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=valid_at)
    if cut is None: return host, seed, {}
    view = _View(host, seed, known_at, _us(cut))
    if valid_at is not None: view.native_valid_at = valid_at
    fields = ("ids", "browse_ids", "direct", "candidates")
    flags = view.lookup([w for k in fields for w in seed.get(k, ())], view.namespaces)
    out = dict(seed, **{k: bool(seed.get(k) or v) for k, v in flags.items()})
    out.update({k: [w for w in seed[k] if view.allowed(w)] for k in fields if k in seed})
    docs = seed.get("docs", {})
    def eligible(doc):
        if not (stamp := doc.get("as_of") or doc.get("cutoff")): return False
        dt = datetime.fromisoformat(stamp)
        return _us(dt if dt.tzinfo else dt.replace(tzinfo=cut.tzinfo)) <= view.limit
    if docs:
        out["docs"] = {i: d for i, d in docs.items() if eligible(d)}
        out["included_docs"] = [i for i in seed.get("included_docs", ()) if i in out["docs"]]
    labels, lines = {docs[i]["text"]: i for i in seed.get("included_docs", ())}, []
    for line in seed["text"].split("\n") if seed["text"] else ():
        if line in labels:
            if labels[line] not in out["docs"]: continue
        elif line.startswith('data="'):
            match = re.match(r"\[[^\]\n]+\] w=([1-9]\d*) ", json.loads(line[5:]))
            EvidenceChanged.when(not match or int(match[1]) not in seed["ids"], "unbound witness frame")
            if int(match[1]) not in out["ids"]: continue
        elif not re.fullmatch(r"physical page [0-9]+|detail [0-9]+ .+", line): raise EvidenceChanged("unknown frame")
        lines.append(line)
    out["text"] = "\n".join(lines)
    disclosure = dict(query_as_of=cut.isoformat(), occurred_through_us=view.limit, known_at=known_at, snapshot=dict(zip(
                          ("cursor", "revocation_epoch", "searchable_s"), view.stamp)), coverage=seed.get("coverage") or "unknown", waterline=seed.get("waterline"),
                      undated_witnesses="excluded", probe_calls=view.calls, query_time=now.isoformat() if now else None)
    view.disclosure = disclosure
    return view, out, disclosure

def scoped(host, question, seed, now, known_at, namespaces, *, valid_at=None):
    """Scope the initial packet and every follow-up before issuing any handle."""
    initial_stamp(seed, known_at)
    view, filtered, cut = prepare(host, question, dict(seed, namespaces=tuple(namespaces)), now, known_at, valid_at=valid_at)
    if not cut: return host, seed
    return view, dict(filtered, boundary=cut)
