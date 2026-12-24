"""Read and normalize bounded timeline evidence."""
from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from .relative_time import parse_relative_time


def attach_source_freshness(packet: dict[str, Any], *, freshness_path: str | Path | None) -> dict[str, Any]:
    if not freshness_path:
        return packet
    try:
        packet["freshness"] = json.loads(Path(freshness_path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError):
        packet["freshness"] = {"status": "unavailable"}
    return packet


def prepare_shilu_query(query: str, *, now=None, tz: str = "UTC") -> dict[str, Any]:
    if now is None:
        now = datetime.now(ZoneInfo(tz))
    window = parse_relative_time(query, now, use_model=False)
    return {"query": query, "window": ({"start_utc_us": window.start_utc_us, "end_utc_us": window.end_utc_us} if window else None), "confidence": window.confidence if window else 0.0}


_CORE21_LOCATE_FIELDS = frozenset(
    {"time_from", "time_to", "strict_time", "order", "collapse", "max_per_family", "fields", "candidate_pool"}
)
_COMPATIBILITY_ERRORS = (AssertionError, AttributeError, KeyError, TypeError, ValueError, RuntimeError)
_NEIGHBOR_ANCHOR_BYTES = 400
_HIGH_CONFIDENCE_FLOOR = 0.8


def _evidence(frame: Mapping[str, Any]) -> list[dict[str, Any]]:
    rows = frame.get("evidence", [])
    if not isinstance(rows, list):
        return []
    result = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        item = dict(row)
        if item.get("occurred_from") is not None:
            item["time_basis"] = "occurred"
        elif _integer(item.get("observed_us")) not in (None, 0):
            item["time_basis"] = "observed"
        else:
            item["time_basis"] = "missing"
        # observed_us is ingestion time.  It is intentionally never rendered
        # as an event date.
        if item["time_basis"] == "occurred":
            occurred = _integer(item.get("occurred_from"))
            if occurred is not None:
                item["event_date"] = datetime.fromtimestamp(occurred / 1_000_000, timezone.utc).strftime("%Y-%m-%d")
        else:
            item.pop("event_date", None)
        result.append(item)
    return result


def _number(value: Any) -> tuple[int, str]:
    try:
        return 1, f"{int(value):030d}"
    except (TypeError, ValueError, OverflowError):
        return 0, str(value or "")


def _revision_key(row: Mapping[str, Any]) -> tuple[tuple[int, str], tuple[int, str]]:
    return _number(row.get("revision")), _number(row.get("w"))


def _integer(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _display_key(row: Mapping[str, Any]):
    """Order genuine ``occurred_from`` records separately from import-only ``observed_us``.

    Genuine event timestamps use tier 2, import-only ``observed_us`` uses tier 1,
    and missing timestamps use tier 0, so a newly imported PDF never disguises its
    import timestamp as newer than a genuine event.
    """
    occurred_us = _integer(row.get("occurred_from"))
    if occurred_us is not None:
        return 2, occurred_us, _revision_key(row)
    observed_us = _integer(row.get("observed_us"))
    if observed_us not in (None, 0):
        return 1, observed_us, _revision_key(row)
    return 0, 0, _revision_key(row)


def _internal_with_legacy_fallback(host: Any, tool: str, args: dict[str, Any]) -> Mapping[str, Any]:
    try:
        return host.internal(tool, **args)
    except _COMPATIBILITY_ERRORS:
        if not _CORE21_LOCATE_FIELDS.intersection(args):
            raise
        legacy = {key: value for key, value in args.items() if key not in _CORE21_LOCATE_FIELDS}
        return host.internal(tool, **legacy)


def _merge_hits(rows: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate witness hits while retaining every alternate provenance."""
    merged: dict[str, dict[str, Any]] = {}
    for raw in rows:
        row = dict(raw)
        witness = row.get("w")
        key = str(witness) if witness is not None else f"quote:{row.get('quote_sha256', id(row))}"
        old = merged.get(key)
        if old is None:
            old = row
            existing = old.get("also_in", [])
            if existing:
                old["also_in"] = list(existing) if isinstance(existing, list) else [existing]
            merged[key] = old
            continue
        alternate = old.setdefault("also_in", [])
        incoming = row.get("also_in", [])
        values = incoming if isinstance(incoming, list) else [incoming]
        # A duplicate from another retrieval channel is provenance in its own
        # right.  Keep its source and any source metadata supplied by Core.
        if row.get("source") is not None and row.get("source") != old.get("source"):
            values = [*values, {key: row.get(key) for key in ("source", "revision", "namespace") if row.get(key) is not None}]
        if row.get("_revision_chain_rank") is not None:
            old["_revision_chain_rank"] = row["_revision_chain_rank"]
        for value in values:
            if value not in alternate and value not in (None, ""):
                alternate.append(value)
    return list(merged.values())


def _locate(
    host: Any,
    query: str,
    *,
    pool_limit: int,
    namespaces: Iterable[str] | None,
    window: Mapping[str, Any] | None = None,
    order: str = "recent",
    time_from: int | None = None,
    time_to: int | None = None,
    collapse: str | None = None,
    max_per_family: int | None = None,
) -> list[dict[str, Any]]:
    effective_collapse = "none" if collapse is None else collapse
    args: dict[str, Any] = {
        "query": query,
        "limit": pool_limit,
        "order": order,
        "collapse": effective_collapse,
        "fields": "index",
    }
    effective_from = time_from
    effective_to = time_to
    if window is not None:
        if effective_from is None:
            effective_from = _integer(window.get("start_utc_us"))
        if effective_to is None:
            effective_to = _integer(window.get("end_utc_us"))
    if effective_from is not None:
        args["time_from"] = effective_from
    if effective_to is not None:
        args["time_to"] = effective_to
    if effective_from is not None or effective_to is not None:
        # Explicit ``time_to`` is a hard as-of upper bound (strict_time=True);
        # natural-language relative windows remain soft so undated docs survive.
        args["strict_time"] = time_to is not None
    if max_per_family is not None:
        args["max_per_family"] = max_per_family
    namespace_values = tuple(namespaces) if namespaces is not None else ()
    allowed = set(namespace_values) if namespaces is not None else None
    if namespaces is not None:
        args["namespaces"] = list(namespace_values)
    frame = _internal_with_legacy_fallback(host, "locate", args)
    rows = _evidence(frame)
    cursor = frame.get("cursor")
    next_start = _integer(frame.get("next_start"))
    # Follow at most two continuation pages. This bounds disclosure while
    # preserving the Core 2.1 next_start contract.
    for _page in range(2):
        if len(rows) >= pool_limit or next_start is None or cursor is None:
            break
        follow_up = dict(args)
        follow_up.update(cursor=cursor, start=next_start, limit=pool_limit - len(rows))
        frame = _internal_with_legacy_fallback(host, "locate", follow_up)
        rows.extend(_evidence(frame))
        next_start = _integer(frame.get("next_start"))
    if allowed is not None:
        rows = [row for row in rows if row.get("namespace") in allowed]
    if time_to is not None:
        # Mirror Rust strict_time=True semantics even when legacy fallback drops
        # Core 2.1 time parameters: require a valid timestamp <= explicit time_to.
        bounded: list[dict[str, Any]] = []
        for row in rows:
            ts = _integer(row.get("occurred_from"))
            if ts in (None, 0):
                ts = _integer(row.get("observed_us"))
            if ts not in (None, 0) and ts <= time_to:
                bounded.append(row)
        rows = bounded
    return _merge_hits(rows)
