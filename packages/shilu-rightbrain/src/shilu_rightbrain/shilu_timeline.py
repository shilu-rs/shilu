"""Deterministic, read-only Shilu v7 timeline disclosure.

This module deliberately knows only the public ``internal`` locate/open
primitives.  It performs ordering and batching in memory and never opens a
canonical database itself.
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from ._timeline_read import (
    _COMPATIBILITY_ERRORS, _HIGH_CONFIDENCE_FLOOR, _NEIGHBOR_ANCHOR_BYTES,
    _display_key, _evidence, _integer, _locate, _merge_hits, _revision_key,
    attach_source_freshness, prepare_shilu_query,
)


def _validate_limits(limit: int, pool_limit: int) -> None:
    if type(limit) is not int or limit < 1:
        raise ValueError("limit must be a positive integer")
    if type(pool_limit) is not int or pool_limit < limit:
        raise ValueError("pool_limit must be an integer >= limit")


def _keep_revision_heads(rows: list[dict[str, Any]], pool_limit: int) -> list[dict[str, Any]]:
    """Bound a pool while retaining both ends of every selected revision chain."""
    heads: dict[str, tuple[tuple[tuple[int, str], tuple[int, str]], str]] = {}
    chain_rows: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        source = row.get("source")
        if not source:
            continue
        key = str(source)
        revision = _revision_key(row)
        prior = heads.get(key)
        if prior is None or revision > prior[0]:
            heads[key] = (revision, str(row.get("w")))
        chain_rows[key].append(row)
    if len(rows) <= pool_limit:
        return rows
    head_w = {w for _, w in heads.values()}
    required_w = set(head_w)
    # A chain's oldest revision is needed for chronological coverage and pair
    # coverage. The latest revision is already a head, but selecting it here
    # makes the invariant explicit even when the input order changes.
    for candidates in chain_rows.values():
        oldest = min(candidates, key=lambda row: (_revision_key(row), _display_key(row)))
        newest = max(candidates, key=lambda row: (_revision_key(row), _display_key(row)))
        required_w.update({str(oldest.get("w")), str(newest.get("w"))})
    selected: list[dict[str, Any]] = []
    selected_ids: set[str] = set()
    for row in sorted(
        rows,
        key=lambda row: (
            str(row.get("w")) in required_w,
            -int(row["_revision_chain_rank"]) if row.get("_revision_chain_rank") is not None else -1_000_000,
            _revision_key(row),
            _display_key(row),
        ),
        reverse=True,
    ):
        witness = str(row.get("w"))
        if witness in selected_ids:
            continue
        if len(selected) < pool_limit:
            selected.append(row)
            selected_ids.add(witness)
    return selected


def _index_raw(
    host: Any,
    query: str,
    *,
    order: str = "latest",
    limit: int = 10,
    pool_limit: int = 24,
    namespaces: Iterable[str] | None = None,
    now=None,
    tz: str = "Asia/Shanghai",
    freshness_path: str | Path | None = None,
    time_from: int | None = None,
    time_to: int | None = None,
    collapse: str | None = None,
) -> dict[str, Any]:
    """Return a deduplicated locate pool with deterministic revision ordering."""
    if order not in {"latest", "relevance"}:
        raise ValueError("order must be latest or relevance")
    _validate_limits(limit, pool_limit)
    prepared = prepare_shilu_query(query, now=now, tz=tz)
    effective_window = dict(prepared["window"] or {})
    if time_from is not None:
        effective_window["start_utc_us"] = time_from
    if time_to is not None:
        effective_window["end_utc_us"] = time_to
    prepared["window"] = effective_window or None
    rows = _locate(
        host, query, pool_limit=pool_limit, namespaces=namespaces, window=prepared["window"],
        order="relevance", time_from=time_from, time_to=time_to, collapse=collapse,
    )
    if order == "latest":
        # Keep both channels inside the relevance-ranked candidate set.  A
        # recent-ranked second channel can promote an unrelated weak hit just
        # because its observed timestamp is newer.
        chain_rows = _locate(
            host, query, pool_limit=pool_limit, namespaces=namespaces, window=prepared["window"],
            order="relevance", time_from=time_from, time_to=time_to,
            collapse="revision_chain",
        )
        for rank, row in enumerate(chain_rows):
            if row.get("source") and (row.get("occurred_from") or row.get("observed_us")):
                row["_revision_chain_rank"] = rank
        rows = _merge_hits([*rows, *chain_rows])
        ranked = [row for row in rows if row.get("_revision_chain_rank") is not None]
        if ranked:
            ranked.sort(key=lambda row: int(row["_revision_chain_rank"]))
            rows = ranked + [row for row in rows if row.get("_revision_chain_rank") is None]
        else:
            rows.sort(key=_display_key, reverse=True)
    rows = _keep_revision_heads(rows, pool_limit)
    rows = rows[:limit]
    return attach_source_freshness(
        {
            "query": query,
            "query_window": prepared,
            "order": order,
            "evidence": rows,
            "count": len(rows),
        },
        freshness_path=freshness_path,
    )


def index(
    host: Any,
    query: str,
    *,
    order: str = "latest",
    limit: int = 10,
    pool_limit: int = 24,
    namespaces: Iterable[str] | None = None,
    now=None,
    tz: str = "Asia/Shanghai",
    freshness_path: str | Path | None = None,
    time_from: int | None = None,
    time_to: int | None = None,
    collapse: str | None = None,
) -> dict[str, Any]:
    """Return the public timeline packet without internal ranking metadata."""
    packet = _index_raw(
        host, query, order=order, limit=limit, pool_limit=pool_limit,
        namespaces=namespaces, now=now, tz=tz, freshness_path=freshness_path,
        time_from=time_from, time_to=time_to, collapse=collapse,
    )
    packet["evidence"] = [
        {key: value for key, value in row.items() if key != "_revision_chain_rank"}
        for row in packet.get("evidence", [])
        if isinstance(row, Mapping)
    ]
    return packet


def _row_bytes(row: Mapping[str, Any]) -> int:
    return len(json.dumps(dict(row), ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def adaptive_neighbor_framing(
    host: Any,
    rows: Iterable[Mapping[str, Any]],
    *,
    max_bytes: int = 1600,
    max_anchors: int = 6,
) -> list[dict[str, Any]]:
    """Expand short, high-confidence anchors by one adjacent turn.

    ``locate(fields="index")`` intentionally omits text.  Center witnesses are
    opened before the short-anchor test, and the final packet is bounded by
    UTF-8 bytes rather than Python character count.
    """
    if type(max_bytes) is not int or max_bytes < 1:
        raise ValueError("max_bytes must be a positive integer")
    if type(max_anchors) is not int or max_anchors < 0:
        raise ValueError("max_anchors must be a non-negative integer")
    source = _evidence({"evidence": list(rows)})
    expanded = list(source)
    for pos, original in enumerate(source):
        if pos >= max_anchors:
            break
        row = dict(original)
        text = row.get("text")
        if (not isinstance(text, str) or not text) and row.get("w") is not None:
            center = _open_center_witness(host, row["w"])
            if center is not None:
                for key in ("text", "occurred_from", "observed_us", "revision", "time_basis", "event_date"):
                    if key in center:
                        row[key] = center[key]
                for key, value in center.items():
                    if key not in row:
                        row[key] = value
            text = row.get("text")
        if row != original:
            expanded = [row if item.get("w") == row.get("w") else item for item in expanded]
        confidence = row.get("confidence", row.get("score", 1.0))
        if not isinstance(text, str) or not text or len(text.encode("utf-8")) >= _NEIGHBOR_ANCHOR_BYTES:
            continue
        try:
            high_confidence = float(confidence) >= _HIGH_CONFIDENCE_FLOOR
        except (TypeError, ValueError):
            high_confidence = False
        if not high_confidence or row.get("w") is None:
            continue
        try:
            frame = host.internal("open", witness=row["w"], before=1, after=1, length=1200)
        except _COMPATIBILITY_ERRORS:
            frame_rows = _fallback_adjacent_witnesses(host, row)
        else:
            frame_rows = _evidence(frame)
        from ._turn_window import _route
        anchor = next((v for v in frame_rows if v.get("w") == row["w"]), row)
        expanded.extend(v for v in frame_rows if _route(v) == _route(anchor) and all(
            v.get(k) == anchor.get(k) for k in ("namespace", "revision", "source")
        ))
    expanded = _merge_hits(expanded)
    occurred_positions = [index for index, row in enumerate(expanded) if row.get("time_basis") == "occurred"]
    if occurred_positions:
        chronological = sorted(
            (expanded[index] for index in occurred_positions),
            key=_display_key,
        )
        for index, row in zip(occurred_positions, chronological):
            expanded[index] = row
    fitted: list[dict[str, Any]] = []
    used = 0
    for row in expanded:
        size = _row_bytes(row) + (1 if fitted else 0)
        if used + size > max_bytes:
            continue
        fitted.append(row)
        used += size
    return fitted


WITNESS_CAP = 6000


def _open_center_witness(host: Any, witness: Any) -> dict[str, Any] | None:
    """Open enough of a center witness to make an honest anchor decision."""
    offset = 0
    center: dict[str, Any] | None = None
    chunks: list[str] = []
    while offset < WITNESS_CAP:
        length = min(2048, WITNESS_CAP - offset)
        try:
            frame = host.internal("open", witness=witness, offset=offset, length=length)
        except _COMPATIBILITY_ERRORS:
            return center
        candidates = _evidence(frame)
        candidate = next((item for item in candidates if item.get("w") == witness), None)
        if candidate is None and candidates:
            candidate = candidates[0]
        if candidate is None:
            return center
        if center is None:
            center = dict(candidate)
        else:
            for key in ("occurred_from", "observed_us", "revision", "time_basis", "event_date"):
                if candidate.get(key) is not None:
                    center[key] = candidate[key]
        text = candidate.get("text")
        if isinstance(text, str) and text:
            chunks.append(text)
            center["text"] = "".join(chunks)
            if len(center["text"].encode("utf-8")) >= _NEIGHBOR_ANCHOR_BYTES:
                break
            total_bytes = _integer(candidate.get("total_bytes"))
            if total_bytes is None or total_bytes <= offset + len(text.encode("utf-8")):
                break
            offset += len(text.encode("utf-8"))
        else:
            total_bytes = _integer(candidate.get("total_bytes"))
            if total_bytes is None or total_bytes <= offset:
                break
            offset += length
    return center


def _fallback_adjacent_witnesses(host: Any, row: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Open numeric neighbors only when the native window request is unavailable."""
    try:
        witness = int(row["w"])
    except (KeyError, TypeError, ValueError):
        return []
    result: list[dict[str, Any]] = []
    for candidate_witness in (witness - 1, witness + 1):
        if candidate_witness < 0:
            continue
        try:
            frame = host.internal("open", witness=candidate_witness, offset=0, length=1200)
        except _COMPATIBILITY_ERRORS:
            continue
        for item in _evidence(frame):
            if item.get("w") != candidate_witness:
                continue
            if row.get("revision") is not None and item.get("revision") != row.get("revision"):
                continue
            result.append(item)
    return result


def _timeline_from_index(packet: Mapping[str, Any]) -> dict[str, Any]:
    rows = [dict(row) for row in packet.get("evidence", []) if isinstance(row, Mapping)]
    # Revision rank is a pool-selection hint only. The public timeline is
    # always chronological, including when the pool was assembled from a
    # latest-chain side channel.
    rows.sort(key=_display_key)
    by_source: dict[str, set[str]] = defaultdict(set)
    namespaces: set[str] = set()
    for row in rows:
        source = str(row.get("source", ""))
        by_source[source].add(str(row.get("revision", "")))
        if row.get("namespace"):
            namespaces.add(str(row["namespace"]))
    chains = sorted(source for source, revisions in by_source.items() if source and len(revisions) > 1)

    def compact(row):
        return {
            key: row.get(key)
            for key in (
                "w",
                "revision",
                "source",
                "namespace",
                "quote_sha256",
                "occurred_from",
                "observed_us",
                "time_basis",
            )
        }
    for row in rows:
        row.pop("_revision_chain_rank", None)
    return {
        **packet,
        "order": "chronological",
        "timeline": rows,
        "evidence": rows,
        "multi_revision_sources": chains,
        "namespaces_seen": sorted(namespaces),
        "earliest": compact(rows[0]) if rows else None,
        "latest": compact(rows[-1]) if rows else None,
    }


def timeline(
    host: Any,
    query: str,
    *,
    limit: int = 10,
    pool_limit: int = 24,
    namespaces: Iterable[str] | None = None,
    now=None,
    tz: str = "Asia/Shanghai",
    freshness_path: str | Path | None = None,
) -> dict[str, Any]:
    """Return the same locate pool as an ascending revision/time line."""
    packet = _index_raw(
        host,
        query,
        order="latest",
        limit=limit,
        pool_limit=pool_limit,
        namespaces=namespaces,
        now=now,
        tz=tz,
        freshness_path=freshness_path,
    )
    return _timeline_from_index(packet)


def details(
    host: Any,
    witness_ids: Iterable[Any],
    *,
    offset: int = 0,
    length: int = 1200,
    max_batch: int = 4,
) -> dict[str, Any]:
    """Open up to one bounded batch of witnesses through the public primitive."""
    ids = list(dict.fromkeys(witness_ids))
    if type(max_batch) is not int or max_batch < 1:
        raise ValueError("max_batch must be a positive integer")
    if len(ids) > max_batch:
        raise ValueError("witness batch exceeds max_batch")
    if type(offset) is not int or offset < 0 or type(length) is not int or length < 1:
        raise ValueError("offset and length must be valid integers")
    if not ids:
        return {"witnesses": [], "evidence": [], "count": 0}
    rows: list[dict[str, Any]] = []
    remaining: list[Any] = []
    try:
        frame = host.internal("open", witnesses=ids, offset=offset, length=length)
        rows.extend(_evidence(frame))
        if frame.get("reason") == "budget_truncated":
            seen = {row.get("w") for row in rows}
            remaining = [witness for witness in ids if witness not in seen]
    except _COMPATIBILITY_ERRORS:
        remaining = list(ids)
    for witness in remaining:
        try:
            rows.extend(
                _evidence(host.internal("open", witness=witness, offset=offset, length=length))
            )
        except _COMPATIBILITY_ERRORS:
            continue
    return {"witnesses": ids, "evidence": rows, "count": len(rows)}


def progressive_read(
    host: Any,
    query: str,
    *,
    open_latest: int = 2,
    open_earliest: int = 1,
    pool_limit: int = 24,
    length: int = 1200,
    namespaces: Iterable[str] | None = None,
    now=None,
    tz: str = "Asia/Shanghai",
    freshness_path: str | Path | None = None,
) -> dict[str, Any]:
    """Build one index/timeline packet and open both ends in one bounded batch."""
    if type(open_latest) is not int or type(open_earliest) is not int or open_latest < 0 or open_earliest < 0:
        raise ValueError("open counts must be non-negative integers")
    packet = _index_raw(
        host,
        query,
        order="latest",
        limit=pool_limit,
        pool_limit=pool_limit,
        namespaces=namespaces,
        now=now,
        tz=tz,
        freshness_path=freshness_path,
    )
    raw_evidence = [row for row in packet.get("evidence", []) if isinstance(row, Mapping)]
    ranked_heads = [row for row in raw_evidence if row.get("_revision_chain_rank") is not None]
    line = _timeline_from_index(packet)
    rows = line["timeline"]
    if open_latest:
        if ranked_heads:
            ranked_heads.sort(key=lambda row: int(row["_revision_chain_rank"]))
            latest_rows = ranked_heads[:open_latest]
            latest_part = [row.get("w") for row in latest_rows]
        else:
            latest_rows = list(reversed(rows[-open_latest:]))
            latest_part = [row.get("w") for row in latest_rows]
    else:
        latest_rows = []
        latest_part = []
    earliest_part: list[Any] = []
    if open_earliest and rows:
        # Prefer earliest revision from the same source as the latest hit when a multi-revision chain exists.
        latest_sources = {str(r.get("source", "")) for r in (latest_rows or rows[-1:]) if r.get("source")}
        same_source = [r for r in rows if str(r.get("source", "")) in latest_sources and r.get("w") not in latest_part]
        if same_source:
            earliest_part = [r.get("w") for r in same_source[:open_earliest]]
        else:
            earliest_part = [row.get("w") for row in rows[:open_earliest]]
    chosen = latest_part + earliest_part
    chosen = list(dict.fromkeys(w for w in chosen if w is not None))[:4]
    opened = details(host, chosen, length=length, max_batch=4)
    return {**line, "opened_witnesses": chosen, "details": opened}


class _CliSubprocessHost:
    """Minimal OSS subprocess adapter for invoking a local shilu CLI binary."""

    def __init__(self, binary: Path, db: Path, trust: Path, allow: tuple[str, ...]):
        self.binary = binary
        self.db = db
        self.trust = trust
        self.allow = ",".join(allow)

    def internal(self, tool: str, **kwargs: Any) -> dict[str, Any]:
        import subprocess

        payload = {k: v for k, v in kwargs.items() if v is not None}
        payload.pop("namespaces", None)
        cmd = [str(self.binary), "--db", str(self.db), "--trust", str(self.trust), "--allow", self.allow, tool, "--json", "-"]
        proc = subprocess.run(cmd, input=json.dumps(payload, ensure_ascii=False), capture_output=True, text=True, check=True)
        out = proc.stdout.strip()
        parsed = json.loads(out) if out.startswith("{") else {}
        return parsed if isinstance(parsed, dict) else {"evidence": []}


def _host_from_args(args: argparse.Namespace):
    if not (args.binary and args.db and args.trust and args.allow):
        raise RuntimeError("pass --binary/--db/--trust/--allow to invoke shilu_timeline directly")
    allow = tuple(item for item in args.allow.split(",") if item)
    if not allow:
        raise ValueError("--allow must contain at least one namespace")
    return _CliSubprocessHost(
        Path(args.binary).resolve(),
        Path(args.db).resolve(),
        Path(args.trust).resolve(),
        allow,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("index", "timeline", "details", "read"))
    parser.add_argument("--binary", default=None)
    parser.add_argument("--db", default=None)
    parser.add_argument("--trust", default=None)
    parser.add_argument("--allow", default=None)
    parser.add_argument("--coverage", default="unavailable")
    parser.add_argument("--query")
    parser.add_argument("--witness", action="append", default=[])
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument("--pool-limit", type=int, default=24)
    parser.add_argument("--length", type=int, default=1200)
    parser.add_argument("--order", choices=("latest", "relevance"), default="latest")
    args = parser.parse_args(argv)
    host = _host_from_args(args)
    if args.command == "details":
        result = details(host, args.witness, length=args.length, max_batch=4)
    elif not isinstance(args.query, str) or not args.query:
        parser.error("--query is required for index, timeline and read")
    elif args.command == "index":
        result = index(host, args.query, order=args.order, limit=args.limit, pool_limit=args.pool_limit)
    elif args.command == "timeline":
        result = timeline(host, args.query, limit=args.limit, pool_limit=args.pool_limit)
    else:
        result = progressive_read(host, args.query, pool_limit=args.pool_limit, length=args.length)
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
