"""Short, query-anchored views for a two-step investigation. No answer material."""

from __future__ import annotations

import json
import re
from collections import Counter

from .episode_periods import sanitize_capture_text
from .query import _GENERIC, _terms


def terms(text):
    return _terms(text) - _GENERIC - {"in", "at", "from", "by", "be", "as", "that", "there"}


def preview(text, query, limit=512, *, fallback=None):
    """Use a dense match window, center an isolated hit. Never expose partial UTF-8."""
    if type(limit) is not int or limit < 16:
        raise ValueError("preview limit")
    value = sanitize_capture_text(text)
    raw = value.encode()
    if len(raw) <= limit:
        return value
    words = sorted(terms(query), key=lambda s: (-len(s), s))[:48]
    if fallback and not any(word.casefold() in value.casefold() for word in words):
        return preview(text, fallback, limit)
    width = limit - 6
    center = len(raw) // 2
    if words and "\t" in value and "\n" in value:
        # A field from an adjacent row must not boost the wrong record.
        rows = value.splitlines()
        def row_score(row):
            overlap = terms(row) & set(words)
            return sum(min(16,len(t)) for t in overlap)
        best_row = max(rows,key=row_score)
        if row_score(best_row):
            if len(best_row.encode()) > width:
                return preview(best_row, query, limit)
            center = len(value[:value.index(best_row)].encode()) + len(best_row.encode()) // 2
            words = []
    if words:
        pattern = re.compile("|".join(map(re.escape, words)), re.I)
        matches = []
        offset = prev = 0
        for m in pattern.finditer(value):
            offset += len(value[prev:m.start()].encode())
            prev = m.start()
            matches.append((offset, m[0].casefold(), len(m[0].encode())))
        counts = Counter()
        start = weight = 0
        best = (0, 0)
        for end, word, size in matches:
            if not counts[word]:
                weight += min(len(word), 16)
            counts[word] += 1
            while start < len(matches) and end + size - matches[start][0] > width:
                old = matches[start][1]
                counts[old] -= 1
                if not counts[old]:
                    weight -= min(len(old), 16)
                    del counts[old]
                start += 1
            if (weight, len(counts)) > best and start < len(matches):
                best = (weight, len(counts))
                center = (matches[start][0] + end + size) // 2
    left = min(max(0, center - width // 2), len(raw) - width)
    window = raw[left:left + width].decode(errors="ignore")
    return ("…" if left else "") + window + ("…" if left + width < len(raw) else "")


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate action field")
    return obj


def action(raw, directory, pages, *, supplied=(), delivered=()):
    if type(raw) is not str or len(raw.encode()) > 2048:
        raise ValueError("action size")
    a = json.loads(raw, object_pairs_hook=_unique)
    if type(a) is not dict:
        raise ValueError("action object")
    op = a.get("op")
    if op == "stop" and set(a) <= {"op", "evidence"}:
        refs = a.get("evidence", [])
        if (isinstance(refs, list) and len(refs) <= 16
                and all(type(i) is str and i in directory for i in refs)
                and len(set(refs)) == len(refs)):
            return a
        raise ValueError("unissued confirmation")
    if op == "search" and set(a) <= {"op", "query", "order", "like"}:
        if "like" in a and not (type(a["like"]) is str and a["like"].startswith("w") and a["like"] in directory):
            raise ValueError("invalid source")
        q = a.get("query")
        if (type(q) is str and q.strip() and q.isprintable() and len(q.encode()) <= 512
                and sanitize_capture_text(q) == q and a.get("order", "relevance") in ("recent", "relevance")):
            return a
    if op == "neighbors" and set(a) <= {"op", "id", "end"} and "id" in a and type(a.get("end",False)) is bool:
        ref = a["id"]
        if type(ref) is str and ref in directory and ref.startswith("w"):
            return a
    if op == "open" and set(a) <= {"op", "ids", "focus"} and "ids" in a:
        if "focus" in a:
            focus = a["focus"]
            if not (isinstance(focus,str) and focus.strip() and focus.isprintable()
                    and len(focus.encode()) <= 512 and sanitize_capture_text(focus) == focus):
                raise ValueError("invalid section focus")
        refs = a["ids"]
        if (type(refs) is list and 1 <= len(refs) <= 8
                and all(type(i) is str and i in directory and i not in delivered for i in refs)
                and len(set(refs)) == len(refs)):
            return a
    if op == "page" and set(a) == {"op", "page"} and type(a["page"]) is int and 1 <= a["page"] <= pages and a["page"] not in supplied:
        return a
    raise ValueError("unsupported or unavailable action")
