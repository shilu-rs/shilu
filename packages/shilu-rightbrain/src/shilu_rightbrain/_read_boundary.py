"""Query-local event-time view over an attested native snapshot."""
import json
import re
from datetime import UTC, datetime, timedelta
from hashlib import sha256

from .agentic import EvidenceChanged, _Pinned, _Scoped, _same

_MONTHS = "january february march april may june july august september october november december".split()
_MONTH = r"(" + "|".join(f"{m[:3]}(?:{m[3:]})?" for m in _MONTHS) + r"|sept)\.?"
_DAY = r"(\d{1,2})(?:st|nd|rd|th)?"
_YEAR = r"(\d{4})"
_DATE = re.compile(
    r"(?:\bas[\s-]+of\b|截至到?|截止(?:到|至)?|时间截点|时间截止点|基准日|查询时点|(?=\d{4}年\d{1,2}月\d{1,2}日(?:为止|以前|之前)))"
    r"\s*[:：]?\s*(?:the\s+)?(?:"
    + _YEAR + r"\s*[-./年]\s*(\d{1,2})\s*[-./月]\s*" + _DAY + r"日?"
    + "|" + _MONTH + r"\s+" + _DAY + r",?\s+" + _YEAR
    + "|" + _DAY + r"\s+(?:of\s+)?" + _MONTH + r",?\s+" + _YEAR
    + r"|(\d{1,2})[-./](\d{1,2})[-./]" + _YEAR
    + r")(?!\d)(?:[ T]+(\d{1,2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?(?:Z|[+-]\d{2}:?\d{2})?))?", re.I)
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def _us(value):
    return (value.astimezone(UTC) - _EPOCH) // timedelta(microseconds=1)


def as_of(question, now):
    """Inclusive local day end, or an explicit instant. Never infer from the task clock."""
    cuts = []
    for m in _DATE.finditer(question):
        if re.search(r"question\s+date\s*[:：]?\s*$", question[:m.start()], re.I):
            continue
        if m[1]:
            y, month, day = map(int, m.group(1, 2, 3))
        elif m[4] or m[8]:
            name = (m[4] or m[8]).lower()[:3]
            month = next(i for i, n in enumerate(_MONTHS, 1) if n.startswith(name))
            y, day = int(m[6] or m[9]), int(m[5] or m[7])
        else:
            month, day, y = map(int, m.group(10, 11, 12))
            if month > 12:
                month, day = day, month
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
        self.stamp = tuple(seed["snapshot"])
        self.known_at = known
        self.namespaces = seed.get("namespaces", getattr(host, "namespaces", None))
        self.bounded = bool(seed.get("bounded"))
        self.seen = {}
        if len(self.stamp) != 3 or (known is not None and (
                type(known) is not int or not 0 <= known <= self.stamp[2])):
            raise EvidenceChanged("invalid snapshot cut")
        if self.bounded:
            self.valid_at = host.valid_at
            self.limit = min(limit, self.valid_at)
            if (self.stamp != tuple(host.stamp) or not set(self.namespaces) <= set(host.namespaces)
                    or type(known) is not int or not 0 < known <= host.known_at):
                raise EvidenceChanged("changed scope")

    def _request(self, op, grants, **kw):
        if self.calls >= (256 if self.bounded else 128):
            raise EvidenceChanged("boundary read limit")
        if self.namespaces is not None and (not grants or not set(grants) <= set(self.namespaces)):
            raise EvidenceChanged("widened scope")
        session = (_Scoped if self.bounded else _Pinned)(self.host, grants, self.known_at)
        if self.bounded and (session.stamp != self.stamp or self.host.valid_at != self.valid_at):
            raise EvidenceChanged("native pin changed")
        session.stamp = self.stamp
        self.calls += 1
        frame = session.request(op, **kw)
        if session.unknown_after_erasure:
            frame = dict(frame, unknown_after_erasure=True)
        return frame

    def _visible(self, row):
        t = row.get("occurred_from")
        key = (_same(row), t)
        if self.seen.setdefault(row["w"], key) != key:
            raise EvidenceChanged("event identity changed")
        return self.allowed(row["w"])

    def lookup(self, ids, grants):
        pending = list(dict.fromkeys(ids))
        flags = {"conflict": False, "unknown_after_erasure": False}
        while pending:
            batch = pending[:6]
            frame = self._request("open", grants, witnesses=batch, length=8)
            rows = frame["evidence"]
            if not rows or [r["w"] for r in rows] != batch[:len(rows)]:
                raise EvidenceChanged("missing or reordered probe")
            for k in flags:
                flags[k] |= bool(frame.get(k) or any(r.get(k) for r in rows))
            for r in rows:
                raw = bytes.fromhex(r["bytes_hex"]) if "bytes_hex" in r else r["text"].encode()
                if (r["offset"] != 0 or not 0 < len(raw) == r["length"] <= 8
                        or sha256(raw).hexdigest() != r["range_sha256"]
                        or (len(raw) == r["total_bytes"] and r["range_sha256"] != r["quote_sha256"])):
                    raise EvidenceChanged("invalid timestamp probe")
                self._visible(r)
            del pending[:len(rows)]
        return flags

    def allowed(self, w):
        t = self.seen[w][1]
        return type(t) is int and abs(t) >= 10**14 and t <= self.limit

    def internal(self, op, **kw):
        if (op not in ("open", "locate") or kw.pop("cursor", self.stamp[0]) != self.stamp[0]
                or kw.pop("known_at", self.known_at) != self.known_at):
            raise EvidenceChanged("changed read boundary")
        if self.bounded and kw.pop("valid_at", self.valid_at) != self.valid_at:
            raise EvidenceChanged("changed validity pin")
        grants = kw.pop("namespaces", self.namespaces)
        frame = self._request(op, grants, **kw)
        rows = frame["evidence"]
        if op == "locate":
            ids = [w for r in rows for w in (r["w"], *r.get("context_ws", ()))]
            if any(type(w) is not int or not 0 < w < 2**63 for w in ids):
                raise EvidenceChanged("invalid linked witness")
            flags = self.lookup([w for w in ids if w not in self.seen], grants)
            frame = dict(frame, **{k: bool(frame.get(k) or v) for k, v in flags.items()})
            if any(_same(r) != self.seen[r["w"]][0] for r in rows):
                raise EvidenceChanged("index identity changed")
            kept = [dict(r, context_ws=[w for w in r["context_ws"] if self.allowed(w)])
                    if "context_ws" in r else r for r in rows if self.allowed(r["w"])]
        else:
            kept = []
            for row in rows:
                if self._visible(row):
                    kept.append(row)
                elif kw.get("after") and row["w"] >= kw["witness"]:
                    break
        if len(kept) != len(rows) and (op == "open" or not kept):
            frame = dict(frame, next_start=None)
        return dict(frame, evidence=kept)


def initial_stamp(seed, known_at):
    stamp = seed.get("snapshot")
    if (type(stamp) not in (tuple, list) or len(stamp) != 3
            or type(stamp[0]) is not str or not stamp[0].strip()
            or any(type(n) is not int or n < 0 for n in stamp[1:])
            or (known_at is not None and (type(known_at) is not int or not 0 <= known_at <= stamp[2]))):
        raise EvidenceChanged("invalid initial snapshot")
    return tuple(stamp)


def prepare(host, question, seed, now, known_at):
    if isinstance(host,_View):
        initial_stamp(seed, known_at)
        if tuple(seed["snapshot"])!=host.stamp or known_at!=host.known_at:
            raise EvidenceChanged("changed prepared snapshot")
        return host, seed, host.disclosure
    cut = as_of(question, now)
    if cut is None:
        return host, seed, {}
    initial_stamp(seed, known_at)
    view = _View(host, seed, known_at, _us(cut))
    fields = ("ids", "browse_ids", "direct", "candidates")
    flags = view.lookup([w for k in fields for w in seed.get(k, ())], view.namespaces)
    out = dict(seed)
    for k, v in flags.items():
        out[k] = bool(seed.get(k) or v)
    for k in fields:
        if k in seed:
            out[k] = [w for w in seed[k] if view.allowed(w)]
    docs = seed.get("docs", {})

    def eligible(doc):
        stamp = doc.get("as_of") or doc.get("cutoff")
        if not stamp:
            return False
        dt = datetime.fromisoformat(stamp)
        return _us(dt if dt.tzinfo else dt.replace(tzinfo=cut.tzinfo)) <= view.limit

    if docs:
        out["docs"] = {i: d for i, d in docs.items() if eligible(d)}
        out["included_docs"] = [i for i in seed.get("included_docs", ()) if i in out["docs"]]
    labels = {docs[i]["text"]: i for i in seed.get("included_docs", ())}
    lines = []
    for line in seed["text"].split("\n") if seed["text"] else ():
        if line in labels:
            if labels[line] not in out["docs"]:
                continue
        elif line.startswith('data="'):
            match = re.match(r"\[[^\]\n]+\] w=([1-9]\d*) ", json.loads(line[5:]))
            if not match or int(match[1]) not in seed["ids"]:
                raise EvidenceChanged("unbound witness frame")
            if int(match[1]) not in out["ids"]:
                continue
        elif not re.fullmatch(r"physical page [0-9]+|detail [0-9]+ .+", line):
            raise EvidenceChanged("unknown frame")
        lines.append(line)
    out["text"] = "\n".join(lines)
    disclosure = dict(query_as_of=cut.isoformat(), occurred_through_us=view.limit,
                      known_at=known_at, snapshot=dict(zip(
                          ("cursor", "revocation_epoch", "searchable_s"), view.stamp)),
                      coverage=seed.get("coverage") or "unknown", waterline=seed.get("waterline"),
                      undated_witnesses="excluded", probe_calls=view.calls,
                      query_time=now.isoformat() if now else None)
    view.disclosure = disclosure
    return view, out, disclosure


def scoped(host, question, seed, now, known_at, namespaces):
    """Scope the initial packet and every follow-up before issuing any handle."""
    initial_stamp(seed, known_at)
    view, filtered, cut = prepare(host, question, dict(seed, namespaces=tuple(namespaces)), now, known_at)
    if not cut:
        return host, seed
    return view, dict(filtered, boundary=cut)
