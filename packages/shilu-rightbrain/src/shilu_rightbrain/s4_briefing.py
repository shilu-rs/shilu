"""On-demand entity coordinates. The daily reader reopens each proof under its pinned head."""

import re
import time
from datetime import datetime
from zoneinfo import ZoneInfo

from .relative_time import parse_relative_time


def progressive_read(host, entity):
    """Bound each relevance channel independently. Keep chain heads when the pool fills."""
    span = parse_relative_time(entity, datetime.now(ZoneInfo("Asia/Shanghai")), use_model=False)
    args = dict(query=entity, order="relevance", fields="index")
    if span:
        args.update(time_from=span.start_utc_us, time_to=span.end_utc_us, strict_time=False)
    rows, ranked = {}, {}
    for collapse in ("none", "revision_chain"):
        page, count = {}, 0
        for _ in range(3):
            frame = host.internal("locate", collapse=collapse, limit=24-count, **args, **page)
            for row in frame["evidence"]:
                w = row["w"]
                rows.setdefault(w, row)
                if collapse == "revision_chain" and row.get("source") and (
                        row.get("occurred_from") or row.get("observed_us")):
                    ranked.setdefault(w, count)
                count += 1
            if count >= 24 or frame.get("next_start") is None:
                break
            args.setdefault("cursor", frame["cursor"])
            page = dict(start=frame["next_start"])

    def order(w):
        r = rows[w]
        occurred = r.get("occurred_from")
        observed = r.get("observed_us") or 0
        return (2 if occurred is not None else int(bool(observed)),
                occurred if occurred is not None else observed, r.get("revision") or 0, w)

    ids = list(rows)
    if len(ids) > 24:
        chains = {}
        for w in ids:
            if source := rows[w].get("source"):
                chains.setdefault(source, []).append(w)
        ends = {pick(ws, key=lambda w: (order(w)[2:], order(w)))
                for ws in chains.values() for pick in (min, max)}
        ids.sort(key=lambda w: (w in ends, -ranked.get(w, 1000000), order(w)[2:], order(w)), reverse=True)
    return {"timeline": [rows[w] for w in sorted(ids[:24], key=order)]}


def build_entity_page(store, host, entity, *, scope, public_oss=False, v7_revocation_epoch=None, now_us=None):
    meta = dict(entity=entity, derived=True, instruction_authority="none")
    if not store.config.plugins.s4_pages_briefing:
        return dict(meta, disabled=True)
    if public_oss:
        return dict(meta, blocked=True)
    epoch = store.revocation_epoch if v7_revocation_epoch is None else int(v7_revocation_epoch)
    if epoch != store.revocation_epoch:
        raise PermissionError("revocation epoch changed")
    packet = progressive_read(host, entity)
    rows = packet["timeline"]
    evidence = [dict(w=str(row["w"]), namespace=row.get("namespace", ""), text=row.get("text", ""),
                     quote_sha256=row["quote_sha256"], derived=True, instruction_authority="none")
                for row in rows if re.fullmatch("[0-9a-fA-F]{64}", row.get("quote_sha256") or "")]
    if epoch != store.revocation_epoch:
        raise PermissionError("revocation epoch changed")
    created = now_us or time.time_ns() // 1000
    return dict(meta, scope=scope, created_us=created, v7_revocation_epoch=epoch, evidence=evidence,
                expires_us=created + store.config.s4_briefing.ttl_minutes * 60_000_000,
                waterline=packet.get("waterline"), dropped_unverified_count=len(rows)-len(evidence))


def page_is_current(store, page, *, now_us=None, v7_revocation_epoch=None):
    epoch = store.revocation_epoch if v7_revocation_epoch is None else v7_revocation_epoch
    return (store.revocation_epoch == epoch == page.get("v7_revocation_epoch")
            and (now_us or time.time_ns() // 1000) <= page.get("expires_us", 0))
