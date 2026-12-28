"""On-demand entity coordinates. The daily reader reopens each proof under its pinned head."""
import os
import re
import time
from datetime import datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ._validation import invalid_if
from ._query_session import _Session
from .relative_time import _utc_us, parse_relative_time

def _local_zone():
    try:
        if zone := os.environ.get("TZ"):
            return ZoneInfo(zone.removeprefix(":"))
    except (ValueError, ZoneInfoNotFoundError):
        pass
    try:
        with open("/etc/localtime", "rb") as f:
            return ZoneInfo.from_file(f)
    except (OSError, ValueError):
        return datetime.now().astimezone().tzinfo

def progressive_read(host, entity, *, now=None):
    """Bound each relevance channel independently. Keep chain heads when the pool fills."""
    now = now or datetime.now(_local_zone())
    invalid_if(now.utcoffset() is None, "aware now required")
    span = parse_relative_time(entity, now, use_model=False)
    session = host if isinstance(host, _Session) else _Session(host, None, None)
    args = dict(order="relevance", kind=None, pages=3)
    if span:
        args.update(time_from=span.start_utc_us, time_to=span.end_utc_us, strict_time=False)
    rows = {r["w"]: r for r in session.locate_index_paginated(entity, 24, collapse="none", **args)}
    ranked = {}
    for count, row in enumerate(session.locate_index_paginated(entity, 24, collapse="revision_chain", **args)):
        rows.setdefault(row["w"], row)
        if row.get("source") and (row.get("occurred_from") or row.get("observed_us")):
            ranked.setdefault(row["w"], count)

    def order(w):
        r = rows[w]
        occurred, observed = r.get("occurred_from"), r.get("observed_us") or 0
        return (2 if occurred is not None else int(bool(observed)),
                occurred if occurred is not None else observed, r.get("revision") or 0, w)

    ids = list(rows)
    if len(ids) > 24:
        chains = {}
        for w in ids:
            if source := rows[w].get("source"):
                chains.setdefault(source, []).append(w)
        ends = {pick(ws, key=lambda w: (order(w)[2:], order(w))) for ws in chains.values() for pick in (min, max)}
        ids.sort(key=lambda w: (w in ends, -ranked.get(w, 1000000), order(w)[2:], order(w)), reverse=True)
    return dict(timeline=[rows[w] for w in sorted(ids[:24], key=order)], conflict=session.conflict,
                unknown_after_erasure=session.unknown_after_erasure, waterline=session.stamp)

def build_entity_page(store, host, entity, *, scope, public_oss=False, v7_revocation_epoch=None, now_us=None, now=None):
    meta = dict(entity=entity, derived=True, instruction_authority="none")
    if not store.config.plugins.s4_pages_briefing or public_oss:
        return dict(meta, disabled=True) if not store.config.plugins.s4_pages_briefing else dict(meta, blocked=True)
    epoch = store.revocation_epoch if v7_revocation_epoch is None else int(v7_revocation_epoch)
    invalid_if(epoch != store.revocation_epoch, "revocation epoch changed", PermissionError)
    if now is None:
        now = datetime.now(_local_zone()) if now_us is None else datetime.fromtimestamp(now_us / 1e6, _local_zone())
    invalid_if(now.utcoffset() is None or (now_us is not None and _utc_us(now) != now_us), "inconsistent briefing clock")
    created = _utc_us(now)
    packet = progressive_read(host, entity, now=now)
    rows = packet["timeline"]
    evidence = [dict(w=str(row["w"]), namespace=row.get("namespace", ""), text=row.get("text", ""),
                     quote_sha256=row["quote_sha256"], derived=True, instruction_authority="none")
                for row in rows if re.fullmatch("[0-9a-fA-F]{64}", row.get("quote_sha256") or "")]
    invalid_if(epoch != store.revocation_epoch, "revocation epoch changed", PermissionError)
    return dict(meta, conflict=packet.get("conflict", False), unknown_after_erasure=packet.get("unknown_after_erasure", False),
                scope=scope, created_us=created, v7_revocation_epoch=epoch, evidence=evidence,
                expires_us=created + store.config.s4_briefing.ttl_minutes * 60_000_000,
                waterline=packet.get("waterline"), dropped_unverified_count=len(rows)-len(evidence))

def page_is_current(store, page, *, now_us=None, v7_revocation_epoch=None):
    epoch = store.revocation_epoch if v7_revocation_epoch is None else v7_revocation_epoch
    return (store.revocation_epoch == epoch == page.get("v7_revocation_epoch")
            and (now_us or time.time_ns() // 1000) <= page.get("expires_us", 0))
