"""Calendar grouping and summary formatting for already supplied evidence only."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import Any

from .config import RightBrainConfig
from .operator_memo import _extract_event_label, _normalize_witness, _utf8_truncate
from .privacy import audience_reference as audience_reference, is_excluded_witness, sanitize_evidence as sanitize_capture_text

GRANULARITIES = ("week", "month", "quarter", "year")


def _period_keys(dt):
    iso_year, iso_week, _ = dt.isocalendar()
    quarter = (dt.month - 1) // 3 + 1
    return {
        "week": f"{iso_year:04d}-W{iso_week:02d}", "month": f"{dt.year:04d}-{dt.month:02d}",
        "quarter": f"{dt.year:04d}-Q{quarter}", "year": f"{dt.year:04d}",
    }


def _episode_id(scope: str, level: str, period: str, ws: list[str], page: int | None) -> str:
    base = hashlib.sha256(f"ep:{scope}:{level}:{period}".encode()).hexdigest()[:24]
    if page is None:
        return base
    identity = json.dumps([base, page, ws])
    return hashlib.sha256(identity.encode()).hexdigest()[:24]


def _make_card(episode_id, scope, level, period, rows, child_ids, max_bytes):
    """Build the sealed projection directly from a nonempty, sorted proof page."""
    def unique(key):
        return list(dict.fromkeys(row[key] for row in rows))

    # Each period receives independent events, with labels computed once per witness.
    events = [row.copy() for row in rows]
    sampled = events if len(events) <= 10 else [events[round(i * ((len(events) - 1) / 9))] for i in range(10)]
    dates = f"{events[0]['date']}..{events[-1]['date']}"
    title = f"[{level.upper()} {period}] {dates} ({len(events)} milestones)"
    summary = "\n".join(f"- [{e['date']}] {e['label']} (w={e['w']})" for e in sampled)
    return {
        "episode_id": episode_id, "scope": scope, "granularity": level, "period_key": period,
        "title": _utf8_truncate(sanitize_capture_text(title), 180),
        "summary": _utf8_truncate(sanitize_capture_text(summary), max_bytes),
        "events": events, "witnesses": unique("w"), "quote_sha256": unique("quote_sha256"),
        "occurred_from": rows[0]["occurred_us"], "occurred_to": rows[-1]["occurred_us"],
        "actors": unique("actor"), "audience_refs": unique("audience_ref"),
        "forward_origins": unique("forward_origin"), "child_episode_ids": child_ids,
        "derived": True, "instruction_authority": "none", "provider": "deterministic",
    }


def _group_by_period(
    witnesses: Iterable[Mapping[str, Any]], *, scope: str, config: RightBrainConfig,
    granularities: tuple[str, ...] = GRANULARITIES, page_size: int | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Link a child only if the parent covers its full proof, including across ISO years."""
    if page_size is not None and not 1 <= page_size <= 32:
        raise ValueError("invalid proof page size")
    if not set(granularities) <= set(GRANULARITIES):
        raise ValueError("invalid granularity")
    children_of = dict(zip(GRANULARITIES[1:], GRANULARITIES))
    needed = set(granularities) | {children_of.get(level) for level in granularities}
    groups = {level: defaultdict(list) for level in GRANULARITIES if level in needed}
    for raw in witnesses:
        if is_excluded_witness(raw, config):
            continue
        item = _normalize_witness(raw)
        if item is None:
            continue
        dt = datetime.fromtimestamp(item["occurred_us"] / 1_000_000, UTC)
        keys = _period_keys(dt)
        item = dict(occurred_us=item.pop("occurred_us"), date=dt.strftime("%Y-%m-%d"),
                    label=_extract_event_label(item.pop("text")), **item)
        for level, buckets in groups.items():
            buckets[keys[level]].append(item)

    levels, previous = {}, {}
    for level, buckets in groups.items():
        cards, children = [], {}
        for period, ordered in sorted(buckets.items()):
            ordered.sort(key=lambda row: (row["occurred_us"], row["w"]))
            size = page_size or len(ordered)
            for start in range(0, len(ordered), size):
                rows = ordered[start:start + size]
                ws = [item["w"] for item in rows]
                support = set(ws)
                page = start // size if page_size else None
                episode_id = _episode_id(scope, level, period, ws, page)
                children.update(dict.fromkeys(ws, (episode_id, support)))
                if level not in granularities:
                    continue
                linked = {previous[w][0]: previous[w][1] for w in ws if w in previous}
                child_ids = [key for key, child_ws in linked.items() if child_ws <= support]
                card = _make_card(episode_id, scope, level, period, rows, child_ids,
                                  config.episode_map.max_card_bytes)
                if page is not None:
                    card["page"] = page
                cards.append(card)
        previous = children
        if level in granularities:
            levels[level] = cards
    return levels
