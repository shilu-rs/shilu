"""Deterministic, zero-LLM evidence routing and packet assembly.

The packetizer only ranks, de-duplicates, and renders caller-supplied evidence.
It never opens a private source, calls a model, or expands a witness on its own.
"""
from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime, tzinfo
from typing import Any
from zoneinfo import ZoneInfo

from ._packing import (
    Candidate,
    Decisions,
    group_spans,
    pack_originals,
    verified_coordinates,
)
from .episode_periods import sanitize_capture_text
from .history_hint import render_observation
from .relative_time import parse_relative_time
from .signals import live_original

_TOKEN_RE = re.compile(r"[A-Za-z0-9_./:-]+|[\u4e00-\u9fff]+")
# Use ASCII identifier boundaries for codes embedded in CJK prose. Quotes
# alone say nothing about whether the enclosed text is a literal identifier.
_CODE_RE = re.compile(
    r"(?<![\w.\\/-])(?:[A-Z]:|[\w.-]+)?[/\\][\w.\\/-]+\.[A-Z0-9]{1,8}\b"
    r"|(?a:\b(?:\d{6}|[A-Z]{2,10}-\d+[A-Z0-9-]*|(?=[0-9a-f]*\d)[0-9a-f]{7,40}"
    r"|(?:ERR|ERROR|E)[_-]?\d{2,}|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)\b)",
    re.IGNORECASE,
)
_DATE_RE = re.compile(r"\b(?:20\d{2}[-/]\d{1,2}[-/]\d{1,2}|20\d{2}[-/]\d{1,2}|昨天|今天|明天|last week|yesterday|today|tomorrow)\b", re.IGNORECASE)
_INTERVAL = re.compile(
    r"\b(?:between|deadline|due date|how (?:long|many (?:days|weeks|months|years)))\b|相隔|多久|几周|几天|截止", re.IGNORECASE
)
_CALENDAR = re.compile(
    r"\b(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|"
    r"sep(?:tember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?\s+\d{1,2}(?:st|nd|rd|th)?\b|"
    r"\b\d{4}[-/]\d{1,2}[-/]\d{1,2}\b|\d{1,2}月\d{1,2}[日号]", re.IGNORECASE
)
_ENUM_RE = re.compile(r"\b(?:how many|list all|all|total|enumerate|count)\b|多少|列出|全部|有哪些|几次|总共|所有", re.IGNORECASE)
_PREF_RE = re.compile(r"\b(?:prefer|preference|style|habit|usually|favorite|like)\b|偏好|习惯|喜欢|风格|倾向", re.IGNORECASE)
_TEMP_RE = re.compile(r"\b(?:when|before|after|earlier|later|recent|yesterday|today|tomorrow|last week|timeline|chronolog(?:ical(?:ly)?)?|order (?:in which|of events))\b|之前|之后|最近|昨天|今天|明天|时间|日期|顺序", re.IGNORECASE)
_MEANINGFUL_STOP = {"the", "a", "an", "of", "to", "for", "and", "or", "is", "in", "on", "我", "的", "是", "了", "吗", "请", "帮", "一下"}
_WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")


def _tokens(value: Any) -> list[str]:
    tokens: list[str] = []
    for token in _TOKEN_RE.findall(str(value or "")):
        if all("\u4e00" <= char <= "\u9fff" for char in token):
            grams = [token[index:index + 2] for index in range(len(token) - 1)]
            tokens.extend(g for g in (grams or [token]) if g not in _MEANINGFUL_STOP)
        else:
            folded = token.casefold().strip(".:")
            if not folded:
                continue
            if folded not in _MEANINGFUL_STOP:
                tokens.append(folded)
    return tokens


def short_exact_boost(query: str) -> bool:
    """Return whether the short-term exact/BM25 channel should be boosted."""
    tokens = _tokens(query)
    return len(tokens) <= 3 or bool(_CODE_RE.search(str(query or "")))


def route_query(query: str) -> str:
    """Classify a query with stable, ordered zero-LLM rules."""
    text = str(query or "").strip()
    if not text:
        return "general"
    if _CODE_RE.search(text):
        return "exact_code"
    if _ENUM_RE.search(text):
        return "enumeration"
    if _TEMP_RE.search(text) or _DATE_RE.search(text):
        return "temporal"
    if _PREF_RE.search(text):
        return "preference"
    return "general"


def _utc_us(value: Any) -> int | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        n = int(value)
        if not n:
            return None
        return n if abs(n) >= 10**14 else n * 1_000_000
    raw = str(value).strip().replace("Z", "+00:00")
    try:
        return int(datetime.fromisoformat(raw).timestamp() * 1_000_000)
    except ValueError:
        return None


def _header(row: Mapping[str, Any], tz_name: str) -> str:
    stamp = _utc_us(row.get("occurred_from", row.get("occurred_us", row.get("observed_us"))))
    if stamp is None:
        return "[undated]"
    try:
        local = datetime.fromtimestamp(stamp / 1_000_000, UTC).astimezone(tz_name if isinstance(tz_name,tzinfo) else ZoneInfo(tz_name))
    except (KeyError, ValueError, OverflowError, OSError):
        try:
            local = datetime.fromtimestamp(stamp / 1_000_000, UTC)
        except (ValueError, OverflowError, OSError):
            return "[undated]"
    return f"[{local:%Y-%m-%d} ({_WEEKDAYS[local.weekday()]})]"


def _text(row: Mapping[str, Any]) -> str:
    return sanitize_capture_text(str(row.get("text") or row.get("content") or row.get("quote") or row.get("excerpt") or ""))


def _author(row: Mapping[str, Any]) -> str:
    return str(row.get("author_class") or row.get("actor") or row.get("author") or "unknown").casefold()


def _score(row: Mapping[str, Any], qtokens: set[str], route: str, short: bool, window=None) -> float:
    text_tokens = set(_tokens(_text(row)))
    overlap = len(qtokens & text_tokens)
    score = float(row.get("relevance", row.get("score", 0)) or 0)
    coverage = overlap / max(1, len(qtokens))
    # Bound the lexical tie-breaker independently of query length.
    score += 0.5 * coverage
    exact_code = route == "exact_code" and any(_CODE_RE.fullmatch(t) for t in qtokens & text_tokens)
    if exact_code or (short and qtokens and qtokens <= text_tokens):
        score = (score + 1.0) * 2.5
    if route == "temporal" and _date_sort(row)[0]:
        score += 1.0
    stamp = _utc_us(row.get("occurred_from", row.get("occurred_us", row.get("observed_us"))))
    if window is not None and stamp is not None and window.start_utc_us <= stamp < window.end_utc_us:
        score += 3.0
    return score


def _norm(text: str) -> str:
    return re.sub(r"\W+", " ", text.casefold(), flags=re.UNICODE).strip()


def _date_sort(row: Mapping[str, Any]):
    stamp = _utc_us(row.get("occurred_from", row.get("occurred_us", row.get("observed_us"))))
    wid = _wid(row)
    # Native w is an integer. Never sort by a per-store blinded source tag.
    if wid.isascii() and wid.isdecimal() and len(wid) <= 20:
        return stamp or 0, 0, int(wid)
    return stamp or 0, 1, wid


def _ordered(rows):
    ordered = sorted(rows, key=_date_sort)
    # Caller-provided turn coordinates, when present, are local to a source.
    # Reorder only that source's slots, preserving the interleaving of stores.
    slots = {}
    for i, row in enumerate(ordered):
        if _date_sort(row)[0] or row.get("derived"):
            continue
        for key in ("source_order", "turn_idx"):
            if type(row.get(key)) is int:
                group = (row.get("namespace"), row.get("source"), row.get("session_id"), key)
                slots.setdefault(group, []).append(i)
                break
    for group, indices in slots.items():
        key = group[-1]
        local = sorted((ordered[i] for i in indices), key=lambda r: r[key])
        for i, row in zip(indices, local):
            ordered[i] = row
    return ordered


_ESCAPES = {ord(c): rf"\u{ord(c):04x}" for c in "<>`\x85\u2028\u2029"}


def _frame_data(text: str) -> str:
    """One quoted data record per line, including any untrusted metadata."""
    return "data=" + json.dumps(text, ensure_ascii=False).translate(_ESCAPES)


def _fit(text: str, budget: int) -> str:
    """Clip before quoting. Never emit a partial JSON escape or delimiter."""
    frame = _frame_data(text)
    if len(frame.encode()) <= budget:
        return frame
    lo, hi = 0, min(len(text), budget)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if len(_frame_data(text[:mid] + "…").encode()) <= budget:
            lo = mid
        else:
            hi = mid - 1
    return _frame_data(text[:lo] + "…") if lo else ""


def _render(row: Mapping[str, Any], tz_name: str, *, also_in: Iterable[str] = (),
            budget: int | None = None) -> str:
    marker = ""
    sources = [str(x) for x in also_in if str(x)]
    if sources:
        marker = " [also_in=" + ",".join(dict.fromkeys(sources)) + "]"
    wid = _wid(row)
    prefix = _header(row, tz_name)
    author = _author(row)
    body = _text(row)
    if row.get("derived") is True and row.get("_observation"):
        body = render_observation(row, body)
    label = f" w={wid}" if wid != "" else ""
    head = f"{prefix}{label} ({author}){marker} "
    frame = _frame_data(head + body)
    if budget is None or len(frame.encode()) <= budget:
        return frame
    # A clipped record must still contain its provenance and a literal prefix.
    if row.get("derived") or not body or len(_frame_data(head + body[0] + "…").encode()) > budget:
        return ""
    return _fit(head + body, budget)


def _coerce_rows(value: Iterable[Mapping[str, Any]] | None) -> list[dict[str, Any]]:
    return [dict(row) for row in (value or ()) if isinstance(row, Mapping)]


def _dedup(rows: list[dict[str, Any]], *, relax: bool, exact, reject, coordinates) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    kept: list[dict[str, Any]] = []
    drops: list[dict[str, Any]] = []
    by_key = {}
    prior_tokens = {}

    def eligible(priors, row):
        # A repeated coordinate still collapses even after several different
        # witnesses with identical text survived. Never trust a row-supplied flag.
        w = coordinates.get(id(row))
        for prior in priors:
            other = coordinates.get(id(prior))
            if w is None or other is None or w == other:
                return prior
        return None

    for row in sorted(rows, key=lambda item: (not exact(item), -item["_score"], _date_sort(item))):
        key = _norm(_text(row))
        if not key:
            reject(row, "other", "empty_normalized_text")
            continue
        identity = (key, exact(row))
        duplicate = eligible(by_key.get(identity, ()), row)
        if duplicate is None and not relax:
            tokens = _tokens(key)
            words = set(tokens)
            prior_tokens[identity] = words, len(tokens)
            for prior_key, priors in by_key.items():
                if prior_key[1] != identity[1]:
                    continue  # A different identifier is not another source for this code.
                prior_words, length = prior_tokens[prior_key]
                # Repeated boilerplate and a short original can share every
                # distinct token without being interchangeable evidence.
                if min(length, len(tokens)) < 0.82 * max(length, len(tokens)):
                    continue
                union = words | prior_words
                if union and len(words & prior_words) / len(union) >= 0.82:
                    duplicate = eligible(priors, row)
                    if duplicate is not None:
                        break
        if duplicate is not None:
            marker = str(row.get("source") or row.get("namespace") or row.get("w") or "source")
            # A native source tag is blinded per store. Reference the
            # authenticated duplicate witness instead of rendering that tag.
            if re.fullmatch(r"[0-9A-Fa-f]{64}", marker):
                marker = f"w:{_wid(row)}" if _wid(row) else "source"
            if len(duplicate["_also_in"]) < 4:
                duplicate["_also_in"].append(sanitize_capture_text(marker)[:64])
            reject(row, "dedup", "near_duplicate")
            drops.append({"w": row.get("w", row.get("witness_id")), "reason": "near_duplicate", "kept": duplicate.get("w", duplicate.get("witness_id"))})
            continue
        row["_also_in"] = []
        by_key.setdefault(identity, []).append(row)
        kept.append(row)
    return kept, drops


def _wid(row: Mapping[str, Any]) -> str:
    return next((str(row[k]) for k in ("w", "witness_id") if row.get(k) not in (None, "")), "")


def _visible(row: Mapping[str, Any], epoch: int | None, *, derived: bool = False) -> bool:
    if derived:
        flags = ("revoked", "stale", "erased", "superseded", "head_erased", "unknown_after_erasure")
        if row.get("is_latest", True) is not True or any(row.get(k, False) is not False for k in flags):
            return False
    else:
        kind = row.get("kind", 1)  # Plain caller-supplied text may lack native coordinates.
        if type(kind) is not int or kind != 1 or not live_original(row):
            return False
    value = row.get("revocation_epoch")
    if value is None:
        return epoch is None or not derived
    if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 20:
        value = int(value)
    return type(value) is int and value >= 0 and (epoch is None or value >= epoch)


def _adjacent(row, neighbor):
    for key in ("domain_id", "scope", "namespace", "source", "revision", "session_id",
                "session_tag", "topic_id", "topic_tag", "topic", "thread_id", "meeting_id", "cwd_root"):
        if row.get(key) != neighbor.get(key):
            return False
    a, b = row.get("turn_idx"), neighbor.get("turn_idx")
    if a is None and b is None:
        return True  # A trusted adjacency loader can return unnumbered turns.
    return type(a) is int and type(b) is int and abs(a - b) == 1


def _add_neighbors(rows, loader, blocked, epoch):
    out = list(rows)
    by_id = {_wid(r): r for r in rows if _wid(r)}
    # Snapshot the anchor priors so a boosted B cannot transitively boost C.
    priors = [float(r.get("relevance", r.get("score", 0)) or 0) for r in rows]
    for row, prior in zip(rows, priors):
        neighbors = row.pop("neighbors", None)
        if neighbors is None and loader and (
            row.get("conversational") or row.get("short") or len(_tokens(_text(row))) <= 8
        ):
            neighbors = loader(row)
        inherited = 0.6 * prior if prior > 0 else 1e-6
        eligible = {}
        for index, neighbor in enumerate(neighbors or ()):
            if index >= 32:
                raise ValueError("unbounded neighbor list")
            if not isinstance(neighbor, Mapping) or not _adjacent(row, neighbor):
                continue
            wid = _wid(neighbor)
            if not wid:
                continue
            if not _visible(neighbor, epoch):
                blocked.add(wid)
            elif wid != _wid(row) and not neighbor.get("derived"):
                eligible.setdefault(wid, neighbor)
        positions = set()
        for wid, neighbor in eligible.items():
            position = neighbor.get("turn_idx")
            if wid in blocked or (position is not None and position in positions):
                continue
            item = by_id.get(wid)
            if item is None:
                item = dict(neighbor)
                item.pop("neighbors", None)
                item["_neighbor"] = True
                by_id[wid] = item
                out.append(item)
            elif not _adjacent(row, item):
                continue
            existing = float(item.get("relevance", item.get("score", 0)) or 0)
            if inherited > existing:
                item["relevance"] = inherited
                item["_neighbor_boost"] = True
            positions.add(position if position is not None else wid)
            if len(positions) == 2:
                break
    return [row for row in out if _wid(row) not in blocked]


def _session_key(row: Mapping[str, Any]) -> str:
    return str(row.get("session_id") or row.get("source") or row.get("namespace") or row.get("w") or row.get("witness_id") or "unknown")


def _rendered(row: Mapping[str, Any], tz_name: str) -> str:
    override = row.get("_rendered_override")
    return str(override) if isinstance(override, str) else _render(row, tz_name, also_in=row.get("_also_in", ()))


def _pack_cards(derived, selected_left, costs, remaining, decisions, exact):
    # Cross-channel dedup: drop derived cards whose witness ID is already in selected_left
    # or whose normalized text / token similarity >= 0.82 duplicates selected_left.
    left_w_ids = {_wid(r) for r in selected_left if _wid(r)}
    left_norms = {_norm(r["text"]) for r in selected_left}
    left_tok_sets = [set(_tokens(r["text"])) for r in selected_left]
    cross_drops: list[dict[str, Any]] = []
    selected = []
    for card in derived:
        cost = costs[id(card)] + 1
        cid = _wid(card)
        supp = {str(x) for x in (card.get("supporting_ws") or ()) if str(x)}
        ctext = _text(card)
        cnorm = _norm(ctext)
        ctoks = set(_tokens(ctext))
        dup_reason: str | None = None
        timeline = card.get("_timeline") is True
        if cid and cid in left_w_ids:
            dup_reason = "cross_channel_witness_in_left"
        elif supp and supp.issubset(left_w_ids) and not timeline:
            dup_reason = "cross_channel_supporting_in_left"
        elif cnorm and cnorm in left_norms:
            dup_reason = "cross_channel_exact_text_in_left"
        elif not timeline and ctoks and any(
            (len(ctoks & lt) / max(1, len(ctoks | lt)) >= 0.82 or len(ctoks & lt) / max(1, min(len(ctoks), len(lt))) >= 0.85)
            for lt in left_tok_sets
        ):
            dup_reason = "cross_channel_near_duplicate_of_left"
        if dup_reason:
            cross_drops.append({"w": cid, "reason": dup_reason})
        elif cost <= remaining:
            card["_channel"] = "derived"
            selected.append(card)
        charged = cost if not dup_reason and cost <= remaining else 0
        outcome = "dedup" if dup_reason else "selected" if charged else "budget"
        decisions.record(card, cost, remaining, outcome, charged=charged, reason=dup_reason, exact=exact(card))
        remaining -= charged
    return selected, cross_drops


def assemble_evidence_packet(
    query: str = "",
    left_witnesses: Iterable[Mapping[str, Any]] = (),
    derived_cards: Iterable[Mapping[str, Any]] = (),
    max_bytes: int = 16000,
    *,
    timezone_name: str = "Asia/Shanghai",
    tz: str | None = None,
    route: str | None = None,
    revocation_epoch: int | None = None,
    domain_id: str | None = None,
    neighbor_loader: Callable[[Mapping[str, Any]], Iterable[Mapping[str, Any]]] | None = None,
    plan_derived: bool = False,
    preserve_distinct_coordinates: bool = True,
    evidence_set=None,
    explain: bool = False,
    now: datetime | None = None,
    **aliases: Any,
) -> dict[str, Any]:
    """Assemble deterministic, byte-bounded evidence with explainable caps.

    Opt in only for originals from one authenticated snapshot. Distinct
    full opens then compete for space even if their text is identical.
    """
    if type(preserve_distinct_coordinates) is not bool:
        raise TypeError("preserve_distinct_coordinates must be boolean")
    if not left_witnesses:
        left_witnesses = aliases.get("left") or aliases.get("open_witnesses") or aliases.get("witnesses") or ()
    if not derived_cards:
        derived_cards = aliases.get("cards") or aliases.get("right_brain_cards") or ()
    if tz:
        timezone_name = tz
    max_bytes = max(0, int(max_bytes))
    chosen_route = route or route_query(query)
    boosted = short_exact_boost(query)
    qtokens = set(_tokens(query))
    window = parse_relative_time(query, now, use_model=False) if now is not None else None
    # Interval questions need endpoints. Give a concise, relevant dated
    # original credit even when its lexical terms were covered by a long reply.
    interval = chosen_route != "exact_code" and _INTERVAL.search(query or "")
    concepts = {
        t.removesuffix("s") for t in qtokens
        if (len(t) >= 5 or (len(t) >= 2 and not t.isascii()))
        and t not in {"相隔", "几天", "几周", "多久", "between"}
    }
    left = _coerce_rows(left_witnesses)
    derived = _coerce_rows(derived_cards)
    # Tagged stores require the caller to bind the domain. Untagged fixtures
    # cannot be mixed into a domain-bound packet (or vice versa).
    left = [r for r in left if r.get("domain_id") == domain_id]
    derived = [dict(r, derived=True) for r in derived if r.get("domain_id") == domain_id]
    if evidence_set is None:
        blocked = {_wid(r) for r in left if _wid(r) and not _visible(r, revocation_epoch)}
        left = [r for r in left if _visible(r, revocation_epoch) and _wid(r) not in blocked]
        left = _add_neighbors(left, neighbor_loader, blocked, revocation_epoch)
    else:
        left, blocked = evidence_set.candidates(left, revocation_epoch)
    # A wholly private capture must leave neither an ID nor a dependent card.
    blocked.update(_wid(r) for r in left if _wid(r) and not _text(r).strip())
    left = [r for r in left if _wid(r) not in blocked and _text(r).strip()]
    derived = [r for r in derived if _visible(r, revocation_epoch, derived=True)
               and _wid(r) not in blocked and _text(r).strip()
               and not any(str(w) in blocked for w in r.get("supporting_ws") or ())]

    codes = {m[0].casefold() for m in _CODE_RE.finditer(query or "")} if chosen_route == "exact_code" else set()
    matches = set()
    decisions = Decisions(left, derived)
    coordinates = (
        verified_coordinates(left, revocation_epoch)
        if preserve_distinct_coordinates and evidence_set is None else {}
    )

    def exact(row):
        return id(row) in matches

    def reject(row, outcome, reason):
        decisions.record(row, len(_render(row, timezone_name).encode()), max_bytes, outcome,
                         reason=reason, exact=exact(row))

    def prepare(rows):
        for row in rows:
            row.pop("_rendered_override", None)
            row.pop("neighbors", None)
            row["text"] = _text(row)
            row["instruction_authority"] = "none"
            for key in ("content", "excerpt", "quote"):
                row.pop(key, None)
            if codes and any(m[0].casefold() in codes for m in _CODE_RE.finditer(row["text"])):
                matches.add(id(row))
            row["_score"] = _score(row, qtokens, chosen_route, boosted, window)
            if (interval and not row.get("derived") and _author(row) in {"user", "owner"}
                    and _CALENDAR.search(row["text"]) and row["_score"] > 0
                    and any(t.removesuffix("s") in concepts for t in _tokens(row["text"]))):
                row["_score"] *= 1 + 512 / (256 + len(row["text"].encode()))
        if evidence_set is not None and rows is left:
            # Distinct authenticated coordinates never imply duplicate facts.
            return rows, []
        return _dedup(rows, relax=chosen_route == "enumeration", exact=exact, reject=reject, coordinates=coordinates)

    left, left_drops = prepare(left)
    derived, derived_drops = prepare(derived)
    costs = {id(r): len(_rendered(r, timezone_name).encode()) for r in [*left, *derived]}
    candidates = [
        Candidate(r, costs[id(r)], set(_tokens(r["text"])), _session_key(r), _author(r),
                  bool(_date_sort(r)[0]), exact(r))
        for r in left
    ]

    def clip(row, remaining):
        return _render(row, timezone_name, also_in=row["_also_in"], budget=remaining)

    # Plan only whole cards. A reservation never competes with an exact code.
    reserve = 0
    if plan_derived and not codes:
        for card in derived:
            cost = costs[id(card)] + 1
            if reserve + cost <= max_bytes // 5:
                reserve += cost
    before_plan = len(decisions.items)
    for reservation in (reserve, 0):
        selected_left, used_left, assistant_cap = pack_originals(
            group_spans(candidates) if evidence_set is not None else candidates,
            qtokens, max_bytes - reservation, max_bytes // 3,
            chosen_route == "enumeration", clip, decisions, evidence_set,
        )
        original_bytes = used_left - max(0, len(selected_left) - 1)
        derived_budget = min(max_bytes - used_left, original_bytes // 4)
        selected_derived, cross_drops = _pack_cards(
            derived, selected_left, costs, derived_budget, decisions, exact
        )
        # Never spend a reservation by clipping or displacing the best original.
        if not reservation or (selected_derived and decisions.items[before_plan]["outcome"] == "selected"):
            break
        # Retry a failed reservation without re-opening neighbors or losing
        # card decisions. Only the final plan is exposed to callers.
        del decisions.items[before_plan:]
        if evidence_set is not None:
            for item in selected_left:
                evidence_set.remove(item["w"])
        for row in [*selected_left, *selected_derived]:
            row.pop("_rendered_override", None)
            row.pop("_channel", None)

    if evidence_set is not None:
        selected_left.sort(key=lambda r: (r["w"], r["offset"]))
    selected = _ordered([*selected_left, *selected_derived])
    packet = "\n".join(_rendered(row, timezone_name) for row in selected)
    if evidence_set is not None and not selected_derived:
        packet = evidence_set.render()
    left_bytes = sum(len(_rendered(row, timezone_name).encode("utf-8")) for row in selected if row.get("_channel") == "left")
    derived_bytes = sum(len(_rendered(row, timezone_name).encode("utf-8")) for row in selected if row.get("_channel") == "derived")
    actual_bytes = max(1, left_bytes + derived_bytes)
    trace = {
        "route": chosen_route,
        "short_query_boost": boosted,
        "now_missing": now is None,
        "relative_time_window": ({"start_utc_us": window.start_utc_us, "end_utc_us": window.end_utc_us, "confidence": window.confidence, "source": window.source} if window else None),
        "per_channel_scores": {"left": [r["_score"] for r in left], "derived": [r["_score"] for r in derived]},
        "dedup_drops": [*left_drops, *derived_drops, *cross_drops],
        "diversity_deferrals": [],
        "assistant_cap_applied": bool(assistant_cap),
        "budget_decisions": decisions.items,
        "budget": {
            "reserved_bytes": reservation, "released_bytes": reserve - reservation,
            "max_bytes": max_bytes, "left_bytes": left_bytes, "derived_bytes": derived_bytes,
            "derived_ratio": derived_bytes / max(1, max_bytes), "actual_derived_ratio": derived_bytes / actual_bytes,
            "left_ratio": left_bytes / actual_bytes,
        },
        "fallback_reasons": ([] if selected else ["no_eligible_evidence"]),
    }
    result: dict[str, Any] = {
        "instruction_authority": "none",
        "packet": packet, "text": packet, "route": chosen_route, "short_exact_boost": boosted,
        "witnesses": selected, "left_witnesses": [r for r in selected if r.get("_channel") == "left"],
        "derived_cards": [r for r in selected if r.get("_channel") == "derived"],
    }
    if explain:
        result["explain"] = trace
    return result


__all__ = ["assemble_evidence_packet", "route_query", "short_exact_boost"]
