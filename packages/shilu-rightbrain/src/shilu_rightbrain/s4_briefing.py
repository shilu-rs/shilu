"""Pull-first entity pages from live timeline evidence."""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any, Protocol

from .config import RightBrainConfig
from .shilu_timeline import progressive_read


class PageContext(Protocol):
    config: RightBrainConfig
    revocation_epoch: int


def _check_epoch(store: PageContext, epoch: int | None) -> None:
    if epoch is not None and store.revocation_epoch != int(epoch):
        raise PermissionError("revocation epoch does not match requested page")


def _point(row: dict[str, Any]) -> dict[str, Any]:
    text = str(row.get("text", row.get("content", row.get("title", ""))))
    quote = str(row.get("quote_sha256") or "").strip()
    if not re.fullmatch(r"[0-9a-fA-F]{64}", quote):
        return {}
    return {
        "text": text,
        "w": str(row.get("w", "")),
        "namespace": str(row.get("namespace", "")),
        "quote_sha256": quote,
        "derived": True,
        "instruction_authority": "none",
    }


def build_entity_page(
    store: PageContext,
    host: Any,
    entity: str,
    *,
    scope: str,
    public_oss: bool = False,
    v7_revocation_epoch: int | None = None,
    freshness_path: str | Path | None = None,
    now_us: int | None = None,
    config: RightBrainConfig | None = None,
) -> dict[str, Any]:
    config = config or store.config
    if not config.plugins.s4_pages_briefing:
        return {"entity": entity, "disabled": True, "derived": True, "instruction_authority": "none"}
    if public_oss:
        return {
            "entity": entity,
            "blocked": bool(public_oss),
            "derived": True,
            "instruction_authority": "none",
        }
    page_epoch = store.revocation_epoch if v7_revocation_epoch is None else int(v7_revocation_epoch)
    _check_epoch(store, page_epoch)
    packet = progressive_read(host, entity, freshness_path=freshness_path)
    evidence = []
    dropped_unverified_count = 0
    for row in packet.get("timeline", packet.get("evidence", [])):
        point = _point(row)
        if point:
            evidence.append(point)
        else:
            dropped_unverified_count += 1
    created = int(now_us or time.time_ns() // 1000)
    _check_epoch(store, page_epoch)
    return {
        "entity": entity,
        "scope": scope,
        "created_us": created,
        "expires_us": created + config.s4_briefing.ttl_minutes * 60 * 1_000_000,
        "v7_revocation_epoch": page_epoch,
        "waterline": packet.get("waterline", packet.get("freshness")),
        "evidence": evidence,
        "dropped_unverified_count": dropped_unverified_count,
        "derived": True,
        "instruction_authority": "none",
        "unobserved_channels": "未观测通道不作结论",
    }


def page_is_current(
    store: PageContext,
    page: dict[str, Any],
    *,
    now_us: int | None = None,
    v7_revocation_epoch: int | None = None,
) -> bool:
    """Validate a previously built page before it is shown to a caller."""
    expected = store.revocation_epoch if v7_revocation_epoch is None else int(v7_revocation_epoch)
    if store.revocation_epoch != expected:
        return False
    return int(page.get("v7_revocation_epoch", -1)) == expected and int(
        now_us or time.time_ns() // 1000
    ) <= int(page.get("expires_us", 0))


def build_pre_meeting_brief(
    store: PageContext,
    host: Any,
    participants_or_topics: list[str] | tuple[str, ...] | str,
    *,
    scope: str,
    public_oss: bool = False,
    v7_revocation_epoch: int | None = None,
    freshness_path: str | Path | None = None,
) -> dict[str, Any]:
    topics = (
        [participants_or_topics] if isinstance(participants_or_topics, str) else list(participants_or_topics)
    )
    pages = [
        build_entity_page(
            store,
            host,
            item,
            scope=scope,
            public_oss=public_oss,
            v7_revocation_epoch=v7_revocation_epoch,
            freshness_path=freshness_path,
        )
        for item in topics
    ]
    return {
        "topics": topics,
        "pages": pages,
        "derived": True,
        "instruction_authority": "none",
        "unobserved_channels": "未观测通道不作结论",
    }
