"""Calendar grouping and summary formatting for already supplied evidence only."""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections import defaultdict
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from typing import Any

from .config import RightBrainConfig
from .privacy import sanitize_capture_text as _sanitize

GRANULARITIES = ("week", "month", "quarter", "year")
_CREDENTIAL_SOURCE_PATTERNS = (
    re.compile(r"(?:^|[/\\])\.env(?:\.|$)", re.IGNORECASE),
    re.compile(r"(?:id_rsa|id_ed25519|\.pem$|\.p12$|\.key$|keychain|credentials?\.(?:json|ya?ml|toml|txt)|secrets?\.(?:json|ya?ml|toml|env))", re.IGNORECASE),
    re.compile(r"embedding-token|api[_-]?key|oauth[_-]?token", re.IGNORECASE),
)


_PRIVATE_TAG = re.compile(r"<(/?)private\b[^>]*(?:>|\Z)", re.IGNORECASE)
_SECRET_FIELD = re.compile(
    r"""(?ix)(?<![a-z0-9])(?:api[_-]?key|access[_-]?token|refresh[_-]?token|pass(?:word|wd)|"""
    r"""(?:oauth|auth)[_-]?token|client[_-]?secret|secret|authorization|cookie)\b["']?\s*[:=]\s*"""
    r"""(?:"(?:[^"\\]|\\[\s\S])*(?:"|\\?\Z)|'(?:[^'\\]|\\[\s\S])*(?:'|\\?\Z)|[^\r\n]+)"""
)
_PEM_START = re.compile(r"-----BEGIN [^-\r\n]*PRIVATE KEY-----", re.IGNORECASE)


def sanitize_capture_text(text: str) -> str:
    """Remove nested private spans before masking, truncation or whitespace folding."""
    depth = start = 0
    parts = []
    for tag in _PRIVATE_TAG.finditer(text):
        if not depth:
            parts.append(text[start:tag.start()])
        depth = max(0, depth - 1) if tag[1] else depth + 1
        start = tag.end()
    if not depth:
        parts.append(text[start:])
    visible = "".join(parts)
    # An incomplete key or quoted assignment must not leak its remaining lines.
    visible = _PEM_START.split(visible, 1)[0]
    return _sanitize(_SECRET_FIELD.sub("[REDACTED:credential]", visible))


def _utf8_truncate(text: str, max_bytes: int) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    return raw[:max_bytes].decode("utf-8", "ignore")


def parse_timestamp_us(value: int | str | None) -> int | None:
    """Parse an integer microsecond timestamp or ISO-8601 date/datetime string into UTC microseconds."""
    if value is None:
        return None
    if isinstance(value, int):
        return value
    raw = str(value).strip()
    if not raw:
        return None
    if raw.isdigit():
        num = int(raw)
        return num * 1_000_000 if num < 10_000_000_000 else num
    iso = raw.replace("Z", "+00:00")
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", iso):
        iso = f"{iso}T00:00:00+00:00"
    dt = datetime.fromisoformat(iso)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return int(dt.timestamp() * 1_000_000)


def _excluded_roots(config: RightBrainConfig) -> tuple[str, ...]:
    roots = list(config.episode_map.excluded_roots)
    env_roots = os.environ.get("SHILU_EXCLUDED_ROOTS", "")
    for item in env_roots.split(os.pathsep):
        cleaned = item.strip()
        if cleaned:
            roots.append(cleaned)
    return tuple(dict.fromkeys(roots))


def is_excluded_witness(row: Mapping[str, Any], config: RightBrainConfig) -> bool:
    """Physically exclude configured isolated roots, private/companion namespaces, and credential-bearing sources."""
    roots = _excluded_roots(config)
    ns_low = str(row.get("namespace") or "").casefold()
    if any(term in ns_low for term in ("companion", "partner", "credential")):
        return True
    candidates = [
        str(row.get("source") or ""),
        str(row.get("path") or ""),
        str(row.get("namespace") or ""),
        str(row.get("logical") or ""),
    ]
    for value in candidates:
        if not value:
            continue
        for root in roots:
            if root and value.startswith(root):
                return True
        if any(pat.search(value) for pat in _CREDENTIAL_SOURCE_PATTERNS):
            return True
    return False


def _period_keys(ts_us: int) -> dict[str, str]:
    dt = datetime.fromtimestamp(ts_us / 1_000_000, tz=UTC)
    iso_year, iso_week, _ = dt.isocalendar()
    quarter = (dt.month - 1) // 3 + 1
    return {
        "week": f"{iso_year:04d}-W{iso_week:02d}",
        "month": f"{dt.year:04d}-{dt.month:02d}",
        "quarter": f"{dt.year:04d}-Q{quarter}",
        "year": f"{dt.year:04d}",
    }


def _iso_date(ts_us: int) -> str:
    return datetime.fromtimestamp(ts_us / 1_000_000, tz=UTC).strftime("%Y-%m-%d")


_CHAT_ENVELOPE_RE = re.compile(
    r"^(?:\[[^\]]{1,140}\]\s*:?\s*|(?:USER|ASSISTANT|SYSTEM|OWNER)\s*:\s*)+",
    re.IGNORECASE,
)
_CHAT_FILLER_RE = re.compile(
    r"^(?:(?:hey|hi|hello|hmm+|uh+|um+|well|so|ok(?:ay)?|thanks|thank you|sure|great|awesome|alright|got it)\b[\s,!.:;-]*)+",
    re.IGNORECASE,
)


def _extract_event_label(text: str, max_bytes: int = 120) -> str:
    cleaned = re.sub(r"\s+", " ", sanitize_capture_text(str(text or ""))).strip()
    no_env = _CHAT_ENVELOPE_RE.sub("", cleaned).strip()
    stripped = _CHAT_FILLER_RE.sub("", no_env).strip()
    if stripped:
        return _utf8_truncate(stripped, max_bytes)
    return _utf8_truncate(no_env, max_bytes)


def _attribution(value: Any) -> str:
    # Removing a private span must not join fragments into "owner" or "direct".
    if not isinstance(value, str) or not value.strip() or sanitize_capture_text(value) != value:
        return "unknown"
    return value.strip()


def audience_reference(row: Mapping[str, Any]) -> str:
    value = row.get("audience_ref") or row.get("audience")
    if isinstance(value, (tuple,list)):
        clean = [_attribution(v) for v in value]
        if not clean or "unknown" in clean:
            return "unknown"
        if len(clean) == 1:
            return clean[0]
        return json.dumps(clean,ensure_ascii=False,separators=(",",":"))
    return _attribution(value)


def _normalize_witness(raw: Mapping[str, Any]) -> dict[str, Any] | None:
    w = raw.get("w", raw.get("witness_id"))
    if w is None or str(w).strip() == "":
        return None
    occ = raw.get("occurred_from", raw.get("occurred_us"))
    if occ in (None, 0, ""):
        occ = raw.get("observed_us")
    if occ in (None, 0, ""):
        return None
    try:
        ts = parse_timestamp_us(occ)
    except ValueError:
        return None
    if ts is None or ts == 0:
        return None
    text = str(raw.get("text") or raw.get("content") or raw.get("excerpt") or "").strip()
    quote_sha = str(raw.get("quote_sha256") or "").strip()
    if not quote_sha:
        quote_sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return {
        "w": str(w),
        "quote_sha256": quote_sha,
        "occurred_us": ts,
        "text": text,
        "actor": _attribution(raw.get("actor")),
        "audience_ref": audience_reference(raw),
        "forward_origin": _attribution(raw.get("forward_origin")),
        "source": str(raw.get("source") or ""),
        "namespace": str(raw.get("namespace") or ""),
    }


def _sample_chronological_events(events: list[dict[str, Any]], max_items: int = 36) -> list[dict[str, Any]]:
    """Uniformly sample across the full chronological span (start, middle, end)."""
    if len(events) <= max_items:
        return events
    if max_items <= 1:
        return events[:1]
    step = (len(events) - 1) / (max_items - 1)
    indices = sorted({round(i * step) for i in range(max_items)})
    return [events[i] for i in indices]


def _summarize_group(
    period_key: str,
    granularity: str,
    events: list[dict[str, Any]],
    *,
    max_bytes: int,
) -> tuple[str, str, str, list[dict[str, Any]]]:
    """Produce a bounded, masked navigation title, summary & distilled milestones."""

    first_date = events[0]["date"] if events else period_key
    last_date = events[-1]["date"] if events else period_key
    title = f"[{granularity.upper()} {period_key}] {first_date}..{last_date} ({len(events)} milestones)"
    sampled_bullets = _sample_chronological_events(events, max_items=10)
    bullets = [f"- [{ev['date']}] {ev['label']} (w={ev['w']})" for ev in sampled_bullets]
    summary = sanitize_capture_text("\n".join(bullets))
    return _utf8_truncate(sanitize_capture_text(title), 180), _utf8_truncate(summary, max_bytes), "deterministic", events


def _episode_id(scope: str, level: str, period: str, ws: list[str], page: int | None) -> str:
    base = hashlib.sha256(f"ep:{scope}:{level}:{period}".encode()).hexdigest()[:24]
    if page is None:
        return base
    identity = json.dumps([base, page, ws])
    return hashlib.sha256(identity.encode()).hexdigest()[:24]


def _make_card(
    episode_id: str,
    *,
    scope: str,
    granularity: str,
    period_key: str,
    events: list[dict[str, Any]],
    witnesses: list[str],
    quote_shas: list[str],
    occurred_from: int,
    occurred_to: int,
    actors: list[str],
    audiences: list[str],
    forwards: list[str],
    child_ids: list[str],
    max_card_bytes: int,
) -> dict[str, Any]:
    ordered_events = sorted(events, key=lambda e: (int(e["occurred_us"]), str(e["w"])))
    title, summary, provider, card_events = _summarize_group(
        period_key,
        granularity,
        ordered_events,
        max_bytes=max_card_bytes,
    )
    return {
        "episode_id": episode_id,
        "scope": scope,
        "granularity": granularity,
        "period_key": period_key,
        "title": title,
        "summary": summary,
        "events": card_events,
        "witnesses": list(dict.fromkeys(witnesses)),
        "quote_sha256": list(dict.fromkeys(quote_shas)),
        "occurred_from": int(occurred_from),
        "occurred_to": int(occurred_to),
        "actors": list(dict.fromkeys(actors)),
        "audience_refs": list(dict.fromkeys(audiences)),
        "forward_origins": list(dict.fromkeys(forwards)),
        "child_episode_ids": list(dict.fromkeys(child_ids)),
        "derived": True,
        "instruction_authority": "none",
        "provider": provider,
    }


def _group_by_period(
    witnesses: Iterable[Mapping[str, Any]],
    *,
    scope: str,
    config: RightBrainConfig,
    granularities: tuple[str, ...] = GRANULARITIES,
    page_size: int | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Bucket original events at every level. A week may span two calendar years.

    Never attach a whole child summary to its first witness. A child link is
    included only when the parent actually covers the complete child proof.
    """
    if page_size is not None and not 1 <= page_size <= 32:
        raise ValueError("invalid proof page size")
    if not set(granularities) <= set(GRANULARITIES):
        raise ValueError("invalid granularity")
    # Derive immediate child IDs even on a year-only request. Switching
    # requested periods must not change the bytes of an unchanged card.
    needed = set(granularities)
    for parent, child in zip(GRANULARITIES[1:], GRANULARITIES):
        if parent in granularities:
            needed.add(child)
    groups = {level: defaultdict(list) for level in GRANULARITIES if level in needed}
    for raw in witnesses:
        if is_excluded_witness(raw, config):
            continue
        item = _normalize_witness(raw)
        if item is None:
            continue
        keys = _period_keys(item["occurred_us"])
        for level, buckets in groups.items():
            buckets[keys[level]].append(item)

    levels = {}
    previous = {}
    for level, buckets in groups.items():
        cards = []
        children = {}
        for period, ordered in sorted(buckets.items()):
            ordered.sort(key=lambda row: (row["occurred_us"], row["w"]))
            size = page_size or len(ordered)
            for start in range(0, len(ordered), size):
                rows = ordered[start:start + size]
                ws = [item["w"] for item in rows]
                support = set(ws)
                page = start // size if page_size else None
                episode_id = _episode_id(scope, level, period, ws, page)
                for w in ws:
                    children[w] = (episode_id, support)
                if level not in granularities:
                    continue
                events = [
                    {
                        "occurred_us": item["occurred_us"],
                        "date": _iso_date(item["occurred_us"]),
                        "label": _extract_event_label(item["text"]),
                        "w": item["w"],
                        "quote_sha256": item["quote_sha256"],
                        "actor": item["actor"],
                        "audience_ref": item["audience_ref"],
                        "forward_origin": item["forward_origin"],
                    }
                    for item in rows
                ]
                linked = {previous[w][0]: previous[w][1] for w in ws if w in previous}
                child_ids = [key for key, child_ws in linked.items() if child_ws <= support]
                card = _make_card(
                    episode_id=episode_id,
                    scope=scope, granularity=level, period_key=period, events=events,
                    witnesses=ws, quote_shas=[item["quote_sha256"] for item in rows],
                    occurred_from=rows[0]["occurred_us"], occurred_to=rows[-1]["occurred_us"],
                    actors=[item["actor"] for item in rows],
                    audiences=[item["audience_ref"] for item in rows],
                    forwards=[item["forward_origin"] for item in rows],
                    child_ids=child_ids, max_card_bytes=config.episode_map.max_card_bytes,
                )
                if page is not None:
                    card["page"] = page
                cards.append(card)
        previous = children
        if level in granularities:
            levels[level] = cards
    return levels
