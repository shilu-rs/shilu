"""In-memory episode navigation, evidence packing and source verification."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Mapping
from typing import Any

from .episode_periods import (
    _extract_event_label,
    _period_keys,
    _sample_chronological_events,
    is_excluded_witness,
    parse_timestamp_us,
    sanitize_capture_text,
)
from .packetizer import _fit, _frame_data, _visible
from .shilu_timeline import details as timeline_details

__all__ = [
    "assemble_episode_evidence_packet", "is_excluded_witness", "parse_timestamp_us",
    "render_episode_navigation", "verify_episode_facts",
]

_WORD_RE = re.compile(r"[A-Za-z0-9_]+|[\u4e00-\u9fff]{1,2}")


def render_episode_navigation(
    episodes: Iterable[Mapping[str, Any]],
    *,
    max_bytes: int = 2800,
    max_events_per_card: int = 4,
) -> str:
    """Render full-span period-balanced navigation cards: Summary FIRST + crisp milestones, never starving later phases."""
    ep_list = [ep for ep in episodes if _visible(ep, None, derived=True)]
    if not ep_list or max_bytes <= 0:
        return ""
    sep_total = 2 * max(0, len(ep_list) - 1)
    usable = max_bytes - sep_total
    if usable <= 0:
        return ""
    parts: list[str] = []
    used = 0
    for idx, ep in enumerate(ep_list):
        remaining_cards = max(1, len(ep_list) - idx)
        remaining_usable = max(0, usable - used)
        if remaining_usable <= 0:
            break
        # Strictly fair share per remaining card (sum never exceeds usable) so later cards are never dropped!
        card_budget = remaining_usable // remaining_cards
        if card_budget <= 0:
            break

        header = (
            f"### {ep.get('title', ep.get('period_key', ''))} "
            f"({ep.get('granularity', '')} {ep.get('period_key', '')})"
        )
        header = sanitize_capture_text(header)
        summary = sanitize_capture_text(str(ep.get("summary") or "")).strip()
        summary_block = f"Summary: {summary}" if summary else ""

        # Guarantee Header + FULL Summary FIRST inside card_budget.
        core_lines = [header]
        if summary_block:
            core_lines.append(summary_block)
        core = "\n".join(core_lines)
        block = _fit(core, card_budget)
        events = [e for e in ep.get("events") or [] if isinstance(e, Mapping)]
        lines = core + "\nTimeline events:"
        for ev in _sample_chronological_events(events, max_items=max(1, max_events_per_card)):
            label = _extract_event_label(str(ev.get("label") or ""), max_bytes=120)
            if not label:
                continue
            date, w = ev.get("date") or "", ev.get("w") or ""
            digest = str(ev.get("quote_sha256") or "")[:12]
            lines += f"\n- {date} | {label} | w={w} | sha={digest}"
            candidate = _frame_data(lines)
            if len(candidate.encode()) > card_budget:
                break
            block = candidate

        if block:
            parts.append(block)
            used += len(block.encode("utf-8"))
    return "\n\n".join(parts)


def _row_chronological_key(row: Mapping[str, Any]) -> tuple[int, int, str]:
    occ = row.get("occurred_from", row.get("occurred_us", row.get("observed_us")))
    try:
        ts = int(occ) if occ is not None else 0
    except (TypeError, ValueError):
        ts = 0
    w = row.get("w")
    try:
        w_num = int(w) if w is not None else 0
    except (TypeError, ValueError):
        w_num = 0
    return (ts, w_num, str(w or ""))


def _format_witness_block(row: Mapping[str, Any], *, max_single_bytes: int = 1800) -> str:
    text = sanitize_capture_text(str(row.get("text") or ""))
    if not text.strip():
        return ""
    ev_date = row.get("event_date") or row.get("date")
    prefix = f"[{ev_date}] " if ev_date else ""
    return _fit(f"{prefix}{text}", max_single_bytes)


def _period_balanced_episode_rows(
    episode_rows: list[dict[str, Any]],
    episodes: list[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Order episode anchor rows round-robin across distinct periods so early periods never monopolize quota."""
    if len(episode_rows) <= 1:
        return episode_rows
    buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)
    w_to_period: dict[str, str] = {}
    for idx, ep in enumerate(episodes):
        pkey = str(ep.get("period_key") or f"ep_{idx}")
        for w in ep.get("witnesses") or []:
            w_to_period.setdefault(str(w), pkey)
    for row in episode_rows:
        w_key = str(row.get("w") or "")
        pkey = w_to_period.get(w_key)
        if pkey is None:
            ts = _row_chronological_key(row)[0]
            pkey = _period_keys(ts)["week"] if ts > 0 else "unknown"
        buckets[pkey].append(row)
    ordered_keys = sorted(buckets)
    queues = [buckets[k] for k in ordered_keys]
    cursors = [0] * len(queues)
    balanced: list[dict[str, Any]] = []
    while True:
        progressed = False
        for i, q_rows in enumerate(queues):
            if cursors[i] < len(q_rows):
                balanced.append(q_rows[cursors[i]])
                cursors[i] += 1
                progressed = True
        if not progressed:
            break
    return balanced


def assemble_episode_evidence_packet(
    primary_rows: Iterable[Mapping[str, Any]],
    *,
    episodes: Iterable[Mapping[str, Any]] = (),
    episode_evidence_rows: Iterable[Mapping[str, Any]] = (),
    max_bytes: int = 16000,
    nav_max_bytes: int = 2800,
    max_events_per_card: int = 4,
    max_single_witness_bytes: int = 1800,
) -> dict[str, Any]:
    """Budget-aware assembly: SELECT by priority FIRST, SORT chronologically SECOND.

    Guarantees exact UTF-8 budgeting with zero post-selection truncation: every witness
    in `retained_ws` / `selected_rows` is present in `packet_text`.
    """
    primary_queue = [dict(r) for r in primary_rows if isinstance(r, Mapping)]
    raw_ep_rows = [dict(r) for r in episode_evidence_rows if isinstance(r, Mapping)]
    # A withdrawn witness also disqualifies duplicates and navigation that cites it.
    blocked = {str(r["w"]) for r in (*primary_queue, *raw_ep_rows)
               if r.get("w") is not None and not _visible(r, None)}
    ep_list = [ep for ep in episodes if _visible(ep, None, derived=True)
               and blocked.isdisjoint(map(str, ep.get("witnesses") or ()))
               and not any(str(e.get("w")) in blocked for e in ep.get("events") or () if isinstance(e, Mapping))]
    nav_header = "[Episode Map Chronological Navigation (derived=true, instruction_authority=none)]\n"
    nav_footer = "\n\n[Chronological Primary Witness Evidence]\n"
    wrapper_overhead = len((nav_header + nav_footer).encode("utf-8"))
    # Strictly clamp navigation budget so wrapper + nav never consumes 100% of max_bytes.
    max_nav_allowed = max(0, min(nav_max_bytes, max_bytes - wrapper_overhead))
    nav_text = (
        render_episode_navigation(ep_list, max_bytes=max_nav_allowed, max_events_per_card=max_events_per_card)
        if ep_list and max_nav_allowed > 0
        else ""
    )
    prefix = f"{nav_header}{nav_text}{nav_footer}" if nav_text else ""
    prefix_bytes = len(prefix.encode("utf-8"))
    body_budget = max(0, max_bytes - prefix_bytes)

    # Stable sort preserves retrieval order on ties.
    primary_queue.sort(key=lambda r: (bool(r.get("is_neighbor")), -float(r.get("score") or 0.0)))
    episode_queue = _period_balanced_episode_rows(raw_ep_rows, ep_list)

    # Interleave: top 4 relevance primary hits first, then 2 primary : 1 period-balanced episode anchor.
    selected: list[dict[str, Any]] = []
    seen_w = blocked.copy()
    used_body = 0

    def try_add(row: dict[str, Any]) -> bool:
        nonlocal used_body
        w = row.get("w")
        w_key = str(w) if w is not None else ""
        if not _visible(row, None) or (w_key and w_key in seen_w):
            return False
        block = _format_witness_block(row, max_single_bytes=max_single_witness_bytes)
        if not block:
            return False
        sep = 2 if selected else 0
        sz = sep + len(block.encode("utf-8"))
        if used_body + sz > body_budget:
            return False
        if w_key:
            seen_w.add(w_key)
        row_copy = dict(row, instruction_authority="none")
        row_copy["text"] = sanitize_capture_text(str(row.get("text") or ""))
        row_copy["_formatted_block"] = block
        selected.append(row_copy)
        used_body += sz
        return True

    p_idx = 0
    e_idx = 0
    added_top = 0
    while p_idx < len(primary_queue) and added_top < 4:
        if try_add(primary_queue[p_idx]):
            added_top += 1
        p_idx += 1

    while p_idx < len(primary_queue) or e_idx < len(episode_queue):
        progressed = False
        for _ in range(2):
            if p_idx < len(primary_queue):
                if try_add(primary_queue[p_idx]):
                    progressed = True
                p_idx += 1
        if e_idx < len(episode_queue):
            if try_add(episode_queue[e_idx]):
                progressed = True
            e_idx += 1
        if not progressed and p_idx >= len(primary_queue) and e_idx >= len(episode_queue):
            break

    # Step 3: ONLY AFTER selection is locked within body_budget, sort selected witnesses chronologically!
    selected.sort(key=_row_chronological_key)
    if selected:
        body = "\n\n".join(row.pop("_formatted_block") for row in selected)
    else:
        fallback = "[NO EVIDENCE RETRIEVED]"
        body = fallback if len(fallback.encode("utf-8")) <= body_budget else ""
    packet_text = prefix + body
    retained_ws = [_normalize_wid(row["w"]) for row in selected if row.get("w") is not None]
    return {
        "instruction_authority": "none",
        "packet_text": packet_text,
        "packet_bytes": len(packet_text.encode("utf-8")),
        "nav_text": nav_text,
        "nav_bytes": len(nav_text.encode("utf-8")),
        "retained_ws": retained_ws,
        "selected_rows": selected,
    }


def _normalize_wid(w: Any) -> Any:
    return int(w) if isinstance(w, str) and w.isdigit() else w


def _balanced_episode_witness_order(ep: Mapping[str, Any]) -> list[Any]:
    """Return an episode's witnesses ordered to cover early, late, and middle milestones first."""
    events = [e for e in (ep.get("events") or []) if isinstance(e, Mapping) and e.get("w") not in (None, "")]
    event_ws = [_normalize_wid(e["w"]) for e in events]
    all_ws = [_normalize_wid(w) for w in (ep.get("witnesses") or []) if w not in (None, "")]
    ordered = list(dict.fromkeys([*event_ws, *all_ws]))
    n = len(ordered)
    if n <= 2:
        return ordered
    # Interleave start, end, middle, then remaining indices uniformly so every period covers full span.
    picked_idx: list[int] = [0, n - 1, n // 2]
    seen_idx = set(picked_idx)
    for k in range(1, n):
        for cand in ((k * (n - 1)) // max(1, min(n - 1, 8)), k):
            if 0 <= cand < n and cand not in seen_idx:
                picked_idx.append(cand)
                seen_idx.add(cand)
    return [ordered[i] for i in picked_idx]


def verify_episode_facts(
    host: Any,
    episodes: Iterable[Mapping[str, Any]],
    *,
    query: str = "",
    max_witnesses: int = 12,
    length: int = 1200,
) -> dict[str, Any]:
    """Verify exact facts behind navigation episodes using period-balanced + query-aware witness selection."""
    ep_list = [ep for ep in episodes if _visible(ep, None, derived=True)]
    if not ep_list or max_witnesses <= 0:
        return {"witnesses": [], "evidence": [], "count": 0}

    witness_ids: list[Any] = []
    seen: set[Any] = set()

    # 1. Query-aware priority selection (up to half the budget, balanced across periods).
    q_tokens = {tok.casefold() for tok in _WORD_RE.findall(query) if len(tok) >= 2} if query.strip() else set()
    if q_tokens:
        query_cap = max(1, max_witnesses // 2)
        per_ep_scored: list[list[tuple[int, int, Any]]] = []
        for ep_idx, ep in enumerate(ep_list):
            scored: list[tuple[int, int, Any]] = []
            for ev in ep.get("events") or []:
                if not isinstance(ev, Mapping) or ev.get("w") in (None, ""):
                    continue
                hay = f"{ev.get('date', '')} {ev.get('label', '')}".casefold()
                hits = sum(1 for tok in q_tokens if tok in hay)
                if hits > 0:
                    scored.append((hits, -int(ev.get("occurred_us") or 0), _normalize_wid(ev["w"])))
            scored.sort(key=lambda x: (-x[0], -x[1]))
            per_ep_scored.append(scored)
        # Round-robin across episodes for query hits so no single episode monopolizes query budget.
        cursors = [0] * len(per_ep_scored)
        while len(witness_ids) < query_cap:
            progressed = False
            for i, scored in enumerate(per_ep_scored):
                while cursors[i] < len(scored):
                    _, _, wid = scored[cursors[i]]
                    cursors[i] += 1
                    if wid not in seen:
                        seen.add(wid)
                        witness_ids.append(wid)
                        progressed = True
                        break
                if len(witness_ids) >= query_cap:
                    break
            if not progressed:
                break

    # 2. Period-balanced round-robin across all episodes (early/late/middle within each episode).
    queues = [_balanced_episode_witness_order(ep) for ep in ep_list]
    q_cursors = [0] * len(queues)
    while len(witness_ids) < max_witnesses:
        progressed = False
        for i, q_ws in enumerate(queues):
            while q_cursors[i] < len(q_ws):
                wid = q_ws[q_cursors[i]]
                q_cursors[i] += 1
                if wid not in seen:
                    seen.add(wid)
                    witness_ids.append(wid)
                    progressed = True
                    break
            if len(witness_ids) >= max_witnesses:
                break
        if not progressed:
            break

    if not witness_ids:
        return {"witnesses": [], "evidence": [], "count": 0}
    result = timeline_details(host, witness_ids, length=length, max_batch=max(4, len(witness_ids)))
    rows = result["evidence"]
    live = [row for row in rows if _visible(row, None)]
    return dict(result, evidence=live, count=len(live),
                unknown_after_erasure=any(r.get("head_erased") or r.get("unknown_after_erasure") for r in rows))
