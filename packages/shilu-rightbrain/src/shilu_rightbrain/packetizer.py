"""Rank and frame supplied evidence only. No private reads, witness expansion or model calls."""
from __future__ import annotations
from bisect import bisect_right
import json, re
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime, tzinfo
from typing import Any
from zoneinfo import ZoneInfo
from ._packing import (Candidate, Decisions, pack_originals, verified_coordinates)
from .privacy import sanitize_evidence as sanitize_capture_text
from .relative_time import parse_relative_time, parse_timestamp_us
from ._primitives import live_original
from ._turn_window import _ROUTE
from ._query_session import disclosure
from ._validation import EXTERNAL_CHANNELS, invalid_if, quarantined
_TOKEN_RE = re.compile(r"[A-Za-z0-9_./:-]+|[\u4e00-\u9fff]+")
# Use ASCII boundaries for codes in CJK prose. Quotes alone cannot identify a code.
_CODE_RE = re.compile(r"(?<![\w.\\/-])(?:[A-Z]:|[\w.-]+)?[/\\][\w.\\/-]+\.[A-Z0-9]{1,8}\b"
    r"|(?a:\b(?:\d{6}|[A-Z]{2,10}-\d+[A-Z0-9-]*|(?=[0-9a-f]*\d)[0-9a-f]{7,40}" r"|(?:ERR|ERROR|E)[_-]?\d{2,}|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)\b)", re.IGNORECASE)
_DATE_RE = re.compile(r"\b(?:20\d{2}[-/]\d{1,2}[-/]\d{1,2}|20\d{2}[-/]\d{1,2}|昨天|今天|明天|last week|yesterday|today|tomorrow)\b", re.IGNORECASE)
_INTERVAL = re.compile(r"\b(?:between|deadline|due date|how (?:long|many (?:days|weeks|months|years)))\b|相隔|多久|几周|几天|截止", re.IGNORECASE)
_CALENDAR = re.compile(r"\b(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|"
        r"sep(?:tember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\.?\s+\d{1,2}(?:st|nd|rd|th)?\b|" r"\b\d{4}[-/]\d{1,2}[-/]\d{1,2}\b|\d{1,2}月\d{1,2}[日号]", re.IGNORECASE)
_ENUM_RE = re.compile(r"\b(?:how many|list all|all|total|enumerate|count)\b|多少|列出|全部|有哪些|几次|总共|所有", re.IGNORECASE)
_PREF_RE = re.compile(r"\b(?:prefer|preference|style|habit|usually|favorite|like)\b|偏好|习惯|喜欢|风格|倾向", re.IGNORECASE)
_TEMP_RE = re.compile(r"\b(?:when|before|after|earlier|later|recent|yesterday|today|tomorrow|last week|timeline|chronolog(?:ical(?:ly)?)?|order (?:in which|of events))\b|之前|之后|最近|昨天|今天|明天|时间|日期|顺序", re.IGNORECASE)
_MEANINGFUL_STOP = {"the", "a", "an", "of", "to", "for", "and", "or", "is", "in", "on", "我", "的", "是", "了", "吗", "请", "帮", "一下"}
_WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
def _bigrams(token): return [token[i:i+2] for i in range(len(token) - 1)] or [token]
def _tokens(value: Any) -> list[str]:
    tokens = []
    for token in _TOKEN_RE.findall(str(value or "")):
        parts = _bigrams(token) if token[0] >= "\u4e00" else [token.casefold().strip(".:")]
        tokens.extend(t for t in parts if t and t not in _MEANINGFUL_STOP)
    return tokens

def short_exact_boost(query: str) -> bool:
    """Return whether the short-term exact/BM25 channel should be boosted."""
    tokens = _tokens(query)
    return len(tokens) <= 3 or bool(_CODE_RE.search(str(query or "")))

def route_query(query: str) -> str:
    """Classify a query with stable, ordered zero-LLM rules."""
    text = str(query or "").strip()
    routes = ((_CODE_RE, "exact_code"), (_ENUM_RE, "enumeration"), (_TEMP_RE, "temporal"), (_DATE_RE, "temporal"), (_PREF_RE, "preference"))
    return next((route for pattern, route in routes if pattern.search(text)), "general")
def _utc_us(value: Any) -> int | None: return parse_timestamp_us(value, packet=True)
def _row_time(row): return _utc_us(row.get("occurred_from", row.get("occurred_us", row.get("observed_us"))))
def _header(row: Mapping[str, Any], tz_name: str) -> str:
    stamp = _row_time(row)
    if stamp is None: return "[undated]"
    try: local = datetime.fromtimestamp(stamp / 1e6, UTC)
    except (ValueError, OverflowError, OSError): return "[undated]"
    try: local = local.astimezone(tz_name if isinstance(tz_name, tzinfo) else ZoneInfo(tz_name))
    except (KeyError, ValueError, OverflowError, OSError): pass  # Fall back to UTC.
    return f"[{local:%Y-%m-%d} ({_WEEKDAYS[local.weekday()]})]"

def _text(row: Mapping[str, Any]) -> str:
    return sanitize_capture_text(str(row.get("text") or row.get("content") or row.get("quote") or row.get("excerpt") or ""))

def _author(row: Mapping[str, Any]) -> str:
    return str(row.get("author_class") or row.get("actor") or row.get("author") or "unknown").casefold()

def _score(row: Mapping[str, Any], qtokens: set[str], route: str, short: bool, window, text_tokens) -> float:
    matched = qtokens & text_tokens
    score = float(row.get("relevance", row.get("score", 0)) or 0) + 0.5 * len(matched) / max(1, len(qtokens))
    exact_code = route == "exact_code" and any(map(_CODE_RE.fullmatch, matched))
    if exact_code or (short and qtokens and qtokens <= text_tokens): score = (score + 1.0) * 2.5
    if route == "temporal" and _date_sort(row)[0]: score += 1.0
    stamp = _row_time(row)
    if window is not None and stamp is not None and window.start_utc_us <= stamp < window.end_utc_us: score += 3.0
    return score

def _date_sort(row: Mapping[str, Any]):
    stamp, wid = _row_time(row), _wid(row)
    # Native w is an integer. Never sort by a per-store blinded source tag.
    if wid.isascii() and wid.isdecimal() and len(wid) <= 20: return stamp or 0, 0, int(wid)
    return stamp or 0, 1, wid

def _ordered(rows):
    ordered = sorted(rows, key=_date_sort)
    # Reorder only within source slots to preserve store interleaving.
    slots = {}
    for i, row in enumerate(ordered):
        if _date_sort(row)[0] or row.get("derived"): continue
        if key := next((k for k in ("source_order", "turn_idx") if type(row.get(k)) is int), None):
            group = (row.get("namespace"), row.get("source"), row.get("session_id"), key)
            slots.setdefault(group, []).append(i)
    for group, indices in slots.items():
        key = group[-1]
        local = sorted((ordered[i] for i in indices), key=lambda r: r[key])
        for i, row in zip(indices, local): ordered[i] = row
    return ordered
_ESCAPES = {ord(c): rf"\u{ord(c):04x}" for c in "<>`\x85\u2028\u2029"}

def _frame_data(text: str) -> str:
    """One quoted data record per line, including any untrusted metadata."""
    return "data=" + json.dumps(text, ensure_ascii=False).translate(_ESCAPES)

def fitting_prefix(text, budget, render):
    """Binary search over code point boundaries, including all framing bytes."""
    lengths = range(1, min(len(text), max(0, budget)) + 1)
    return bisect_right(lengths, budget, key=lambda n: len(render(text[:n]).encode()))

def _fit(text: str, budget: int) -> str:
    frame = _frame_data(text)
    if len(frame.encode()) <= budget: return frame
    n = fitting_prefix(text, budget, lambda part: _frame_data(part + "…"))
    return _frame_data(text[:n] + "…") if n else ""
_CHANNELS = EXTERNAL_CHANNELS | {"ai_conversation", "personal_note", "transcript", "chat", "meeting_notes", "host_handoff",
                         "work_note", "local_notes", "chat_export", "owner_explicit_cli", "owner_direct_input", "oa_approval_log", "erp_system_log",
                         "internal_qa_log", "internal_finance_ledger", "ai_draft_scratch"}

def _provenance(row):
    # These are reported coordinates, never an authority or independence grant.
    def field(value): return value.strip().lower() if isinstance(value, str) else ""
    row = disclosure(row)
    channel = field(row.get("origin_channel"))
    channel, actor = channel if channel in _CHANNELS else "unknown", field(row["actor"])
    actor, speaker = actor if re.fullmatch(r"[\w.-]{1,40}", actor) else "unknown", field(row.get("speaker"))
    if speaker in ("user", "assistant", "agent_write", "import") and speaker != actor: actor += "/" + speaker
    forward, relay = field(row.get("forward_origin")), row.get("relay")
    if channel in EXTERNAL_CHANNELS: status = "untrusted"
    elif speaker in ("assistant", "agent_write") or channel == "ai_draft_scratch": status = "draft"
    elif channel != "unknown" and forward in ("direct", "none") and not relay: status = "direct"
    else:
        status = ""
    if relay: status = (status + " unverified relay").strip()
    if channel == "unknown" and not status:
        if actor == "unknown": return "unknown"
        return actor + (" unknown" if row.get("origin_channel") or forward else " ?")
    return f"{actor} {channel} {status or 'unknown'}"

def _render(row: Mapping[str, Any], tz_name: str, *, also_in: Iterable[str] = (), budget: int | None = None, body=None) -> str:
    if quarantined(row): return ""
    sources = dict.fromkeys(str(x) for x in also_in if str(x))
    marker = f" [also_in={','.join(sources)}]" if sources else ""
    wid, prefix, body = _wid(row), _header(row, tz_name), _text(row) if body is None else body
    label = f" w={wid}" if wid != "" else ""
    if row.get("head_w", row.get("w")) != row.get("w"): marker += f" [historical match; current w={row['head_w']}]"
    head = f"{prefix}{label} ({_provenance(row)}){marker} "
    frame = _frame_data(head + body)
    if budget is None or len(frame.encode()) <= budget: return frame
    # A clipped record must still contain its provenance and a literal prefix.
    if row.get("derived") or not body or len(_frame_data(head + body[0] + "…").encode()) > budget: return ""
    return _fit(head + body, budget)

def _coerce_rows(value: Iterable[Mapping[str, Any]] | None) -> list[dict[str, Any]]:
    return [dict(row) for row in (value or ()) if isinstance(row, Mapping)]

def _dedup(rows: list[dict[str, Any]], *, exact, reject, coordinates) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    kept: list[dict[str, Any]] = []
    drops: list[dict[str, Any]] = []
    by_key = {}
    def eligible(priors, row):
        # Only distinct verified coordinates exempt a duplicate.
        w = coordinates.get(id(row))
        return next((prior for prior in priors if w is None or coordinates.get(id(prior)) in (None, w)), None)
    for row in sorted(rows, key=lambda item: (not exact(item), -item["_score"], _date_sort(item))):
        key = row["text"]
        if not any(c.isalnum() or c == "_" for c in key):
            reject(row, "other", "empty_normalized_text")
            continue
        identity = (key, exact(row))
        duplicate = eligible(by_key.get(identity, ()), row)
        if duplicate is not None:
            marker = str(row.get("source") or row.get("namespace") or row.get("w") or "source")
            # Render the authenticated duplicate witness instead of the blinded source tag.
            if re.fullmatch(r"[0-9A-Fa-f]{64}", marker): marker = f"w:{_wid(row)}" if _wid(row) else "source"
            if len(duplicate["_also_in"]) < 4: duplicate["_also_in"].append(sanitize_capture_text(marker)[:64])
            reject(row, "dedup", "exact_duplicate")
            drops.append({"w": row.get("w", row.get("witness_id")), "reason": "exact_duplicate", "kept": duplicate.get("w", duplicate.get("witness_id"))})
            continue
        row["_also_in"] = []
        by_key.setdefault(identity, []).append(row)
        kept.append(row)
    return kept, drops

def _wid(row: Mapping[str, Any]) -> str:
    return next((str(row[k]) for k in ("w", "witness_id") if row.get(k) not in (None, "")), "")

def _visible(row: Mapping[str, Any], epoch: int | None) -> bool:
    kind = row.get("kind", 1)
    if type(kind) is not int or kind != 1 or not live_original(row): return False
    value = row.get("revocation_epoch")
    if value is None: return True
    if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 20: value = int(value)
    return type(value) is int and value >= 0 and (epoch is None or value >= epoch)

def _block_relays(rows, blocked):
    # A supplied tombstone can only deny. Never resolve free-form forwarding
    # strings or infer a live parent from the absence of a tombstone.
    if not blocked: return
    children = {}
    for row in rows:
        parent = row.get("parent_wid")
        if type(parent) is int: children.setdefault(str(parent), []).append(row)
    pending = list(blocked)
    while pending:
        for child in children.pop(pending.pop(), ()):
            child["parent_revoked"] = True
            if (w := _wid(child)) and w not in blocked:
                blocked.add(w)
                pending.append(w)

def _adjacent(row, neighbor):
    if any(row.get(k) != neighbor.get(k) for k in ("namespace", "source", "revision", *_ROUTE)): return False
    a, b = row.get("turn_idx"), neighbor.get("turn_idx")
    # A trusted adjacency loader can return unnumbered turns.
    return a is b is None or (type(a) is type(b) is int and abs(a - b) == 1)

def _add_neighbors(rows, loader, blocked, epoch):
    if not loader and all("neighbors" not in r for r in rows): return rows
    out, by_id = list(rows), {_wid(r): r for r in rows if _wid(r)}
    # Snapshot the anchor priors so a boosted B cannot transitively boost C.
    priors = [float(r.get("relevance", r.get("score", 0)) or 0) for r in rows]
    for row, prior in zip(rows, priors):
        neighbors = row.pop("neighbors", None)
        if neighbors is None and loader and (row.get("conversational") or row.get("short") or len(_tokens(_text(row))) <= 8):
            neighbors = loader(row)
        inherited, eligible = 0.6 * prior if prior > 0 else 1e-6, {}
        for index, neighbor in enumerate(neighbors or ()):
            invalid_if(index >= 32, "unbounded neighbor list")
            if not isinstance(neighbor, Mapping) or not _adjacent(row, neighbor) or not (wid := _wid(neighbor)): continue
            if not _visible(neighbor, epoch): blocked.add(wid)
            elif wid != _wid(row) and not neighbor.get("derived"): eligible.setdefault(wid, neighbor)
        positions = set()
        for wid, neighbor in eligible.items():
            position = neighbor.get("turn_idx")
            if wid in blocked or (position is not None and position in positions): continue
            item = by_id.get(wid)
            if item is None:
                item = by_id[wid] = dict(neighbor, _neighbor=True)
                item.pop("neighbors", None)
                out.append(item)
            elif not _adjacent(row, item): continue
            existing = float(item.get("relevance", item.get("score", 0)) or 0)
            if inherited > existing: item.update(relevance=inherited, _neighbor_boost=True)
            positions.add(position if position is not None else wid)
            if len(positions) == 2: break
    return [row for row in out if _wid(row) not in blocked]

def _session_key(row: Mapping[str, Any]) -> str:
    return str(row.get("session_id") or row.get("source") or row.get("namespace") or row.get("w") or row.get("witness_id") or "unknown")

def assemble_evidence_packet(query: str = "", left_witnesses: Iterable[Mapping[str, Any]] = (),
        derived_cards: Iterable[Mapping[str, Any]] = (), max_bytes: int = 16000, *, timezone_name: str = "Asia/Shanghai", tz: str | None = None, route: str | None = None,
        revocation_epoch: int | None = None, domain_id: str | None = None, neighbor_loader: Callable[[Mapping[str, Any]], Iterable[Mapping[str, Any]]] | None = None,
                             plan_derived: bool = False, preserve_distinct_coordinates: bool = True, explain: bool = False,
                             now: datetime | None = None, recent_ids=(), **aliases: Any) -> dict[str, Any]:
    """Frame originals only. Legacy card arguments are never inspected or delivered."""
    invalid_if(type(preserve_distinct_coordinates) is not bool, "preserve_distinct_coordinates must be boolean", TypeError)
    if not left_witnesses:
        left_witnesses = aliases.get("left") or aliases.get("open_witnesses") or aliases.get("witnesses") or ()
    if tz: timezone_name = tz
    max_bytes, chosen_route = max(0, int(max_bytes)), route or route_query(query)
    boosted, qtokens = short_exact_boost(query), set(_tokens(query))
    window = parse_relative_time(query, now, use_model=False) if now is not None else None
    # Reward dated endpoints even if a long reply covered their lexical terms.
    interval = chosen_route != "exact_code" and _INTERVAL.search(query or "")
    concepts = {t.removesuffix("s") for t in qtokens if (len(t) >= 5 or (len(t) >= 2 and not t.isascii())) and t not in {"相隔", "几天", "几周", "多久", "between"}}
    left = _coerce_rows(left_witnesses)
    # Require caller-bound domains for tagged stores. Never mix in untagged fixtures.
    left = [r for r in left if r.get("domain_id") == domain_id]
    blocked = {_wid(r) for r in left if _wid(r) and not _visible(r, revocation_epoch)}
    _block_relays(left, blocked)
    left = [r for r in left if _visible(r, revocation_epoch) and _wid(r) not in blocked]
    left = _add_neighbors(left, neighbor_loader, blocked, revocation_epoch)
    cleaned = {id(r): _text(r) for r in left}
    words = {text: set(_tokens(text)) for text in set(cleaned.values())}
    # A wholly private capture must leave neither an ID nor a dependent relay.
    blocked.update(_wid(r) for r in left if _wid(r) and not cleaned[id(r)].strip())
    _block_relays(left, blocked)
    left = [r for r in left if _wid(r) not in blocked and not quarantined(r) and cleaned[id(r)].strip()]
    codes = {m[0].casefold() for m in _CODE_RE.finditer(query or "")} if chosen_route == "exact_code" else set()
    matches, decisions = set(), Decisions(left)
    coordinates = (verified_coordinates(left, revocation_epoch) if preserve_distinct_coordinates else {})
    def exact(row): return id(row) in matches
    def reject(row, outcome, reason):
        decisions.record(row, len(_render(row, timezone_name, body=row["text"]).encode()), max_bytes, outcome, reason=reason, exact=exact(row))
    def prepare(rows):
        for row in rows:
            row.pop("_rendered_override", None)
            row.pop("neighbors", None)
            row["text"] = cleaned[id(row)]
            row["instruction_authority"] = "none"
            for key in ("content", "excerpt", "quote"): row.pop(key, None)
            if codes and any(m[0].casefold() in codes for m in _CODE_RE.finditer(row["text"])): matches.add(id(row))
            row["_score"] = _score(row, qtokens, chosen_route, boosted, window, words[row["text"]])
            if (interval and not row.get("derived") and _author(row) in {"user", "owner"}
                    and _CALENDAR.search(row["text"]) and row["_score"] > 0 and any(t.removesuffix("s") in concepts for t in words[row["text"]])):
                row["_score"] *= 1 + 512 / (256 + len(row["text"].encode()))
        return _dedup(rows, exact=exact, reject=reject, coordinates=coordinates)
    left, left_drops = prepare(left)
    rendered = {id(r): _render(r, timezone_name, also_in=r["_also_in"], body=r["text"]) for r in left}
    costs = {k: len(frame.encode()) for k, frame in rendered.items()}
    candidates = [Candidate(r, costs[id(r)], words[r["text"]], _session_key(r), _author(r), bool(_date_sort(r)[0]), exact(r)) for r in left]
    def clip(row, remaining):
        return _render(row, timezone_name, also_in=row["_also_in"], budget=remaining, body=row["text"])
    selected, _, assistant_cap = pack_originals(
        candidates, qtokens, max_bytes, max_bytes // 3, chosen_route == "enumeration", clip, decisions, recent_ids=recent_ids)
    selected = _ordered(selected)
    for row in selected:
        if override := row.get("_rendered_override"):
            rendered[id(row)], costs[id(row)] = override, len(override.encode())
    packet, left_bytes = "\n".join(rendered[id(row)] for row in selected), sum(costs[id(r)] for r in selected)
    trace = {"route": chosen_route, "short_query_boost": boosted, "now_missing": now is None,
             "relative_time_window": ({"start_utc_us": window.start_utc_us, "end_utc_us": window.end_utc_us, "confidence": window.confidence, "source": window.source} if window else None),
             "per_channel_scores": {"left": [r["_score"] for r in left], "derived": []},
             "dedup_drops": left_drops, "diversity_deferrals": [],
             "assistant_cap_applied": bool(assistant_cap), "budget_decisions": decisions.items, "budget": {
             "reserved_bytes": 0, "released_bytes": 0, "max_bytes": max_bytes, "left_bytes": left_bytes, "derived_bytes": 0,
             "derived_ratio": 0, "actual_derived_ratio": 0,
             "left_ratio": int(bool(left_bytes))}, "fallback_reasons": ([] if selected else ["no_eligible_evidence"])}
    result: dict[str, Any] = {"instruction_authority": "none", "packet": packet, "text": packet, "route": chosen_route, "short_exact_boost": boosted,
                              "witnesses": selected, "left_witnesses": list(selected),
                              "derived_cards": []}
    if explain: result["explain"] = trace
    return result
__all__ = ["assemble_evidence_packet", "route_query", "short_exact_boost"]
