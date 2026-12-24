"""Stable, advisory preferences from current, original witnesses only."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from hashlib import sha256
from typing import Literal

from .memo import _digest, _identifier
from .signals import live_original


@dataclass(frozen=True, slots=True, repr=False)
class Preference:
    key: str
    value: str
    source: Literal["confirmed", "automatic"]
    domain_id: str
    scope: str
    w: int
    quote_sha256: str
    category: Literal["format", "habit"]


# Both columns are closed vocabularies. Even a confirmed quote cannot introduce
# a topic, an instruction to act, or a new key into the prefix.
_FORMAT = {
    "language": ("en", "zh", "中文", "英文"),
    "verbosity": ("brief", "concise", "balanced", "detailed"),
    "layout": ("bullets", "numbered", "table", "paragraphs"),
    "format": ("markdown", "plain", "bullets", "table"),
    "summary": ("first", "last"),
}
_HABIT = {
    "workflow": ("plan_first", "tests_first", "verify_before_delivery", "先验证再交付"),
    "review": ("risks_first", "findings_first", "先看风险"),
    "handoff": ("include_tests", "include_next_steps", "附验证结果"),
}


def _eligible(p: Preference, domain_id: str, scope: str) -> bool:
    if type(p) is not Preference or not _identifier(p.w):
        return False
    if any(type(s) is not str for s in (
        p.domain_id, p.scope, p.key, p.value, p.source, p.category, p.quote_sha256,
    )):
        return False
    if p.domain_id != domain_id or p.scope != scope or not _digest(p.quote_sha256):
        return False
    if p.category == "format" and p.source in ("automatic", "confirmed"):
        return p.value in _FORMAT.get(p.key, ())
    return p.category == "habit" and p.source == "confirmed" and p.value in _HABIT.get(p.key, ())


def _matches(p: Preference, row: dict) -> bool:
    for field in ("w", "domain_id", "scope", "key", "category", "quote_sha256"):
        expected = getattr(p, field)
        if type(row.get(field)) is not type(expected) or row[field] != expected:
            return False
    text = row.get("text")
    if type(text) is not str or text not in (p.value, f"{p.key}={p.value}"):
        return False
    confirmed = row.get("authority_confirmed")
    return (
        type(row.get("kind")) is int and row["kind"] == 1
        and row.get("derived") is False
        and live_original(row)
        and row.get("direct") is True and row.get("forward_origin") in ("direct", "none")
        and type(row.get("actor")) is str and row["actor"] == "owner"
        and type(confirmed) is bool and (p.source == "automatic" or confirmed)
        and row.get("content_sha256", p.quote_sha256) == p.quote_sha256 == sha256(text.encode()).hexdigest()
    )


def render_prefix(
    preferences: Iterable[Preference],
    *,
    scope: str,
    open_witness: Callable[[int], dict | None],
    domain_id: str = "owner",
    max_bytes: int = 1024,
) -> str:
    """Render whole lines, with confirmed choices first and ambiguous keys silent.

    Supply the current preference snapshot and a domain-bound opener that
    withdraws revoked or superseded proofs. The native quote must be exactly
    the value or key=value. Automatic formatting needs direct owner evidence
    but no confirmation. Nothing here confers permission to act.
    """
    if (type(scope) is not str or scope not in ("work", "personal")
            or type(domain_id) is not str or domain_id not in ("owner", "partner")
            or type(max_bytes) is not int or max_bytes <= 0):
        return ""

    candidates = defaultdict(set)
    for p in preferences:
        if _eligible(p, domain_id, scope):
            candidates[p.w].add(p)

    def read() -> set[Preference]:
        live = set()
        for w in sorted(candidates):
            try:
                row = open_witness(w)
            except Exception:
                # Missing or inaccessible evidence grants nothing.
                continue
            if type(row) is dict:
                proof = row.copy()
                live.update(p for p in candidates[w] if _matches(p, proof))
        return live

    # Recheck before emitting. A moving witness set cannot be safely combined.
    # For transactional isolation the caller must pin a snapshot across opens.
    active = read()
    if not active or active != read():
        return ""

    choices = defaultdict(set)
    for p in active:
        choices[p.source, p.category, p.key].add(p.value)

    lines = []
    for source, category, key in sorted(choices, key=lambda k: (k[0] != "confirmed", k)):
        if source == "automatic" and ("confirmed", category, key) in choices:
            continue
        values = choices[source, category, key]
        if len(values) != 1:
            continue
        line = f"preference.{source}.{category}.{key}={next(iter(values))}\n"
        size = len(line.encode())
        if size > max_bytes:
            break
        lines.append(line)
        max_bytes -= size
    return "".join(lines)


def requests_reference(request: str) -> bool:
    """Only an explicit, stand-alone request for the usual style is eligible.

    Permission is per turn. Compound requests, neutral wording and current
    formatting directives cannot accidentally activate an earlier preference.
    """
    import re

    return type(request) is str and bool(re.fullmatch(
        r"(?:请)?(?:沿用|按|使用)(?:我)?(?:平时|惯用|通常|之前|以往)(?:的)?"
        r"(?:格式|习惯|风格|工作习惯)(?:来|回答|回复|处理)?[。！!]?"
        r"|(?:please )?(?:use|follow) my usual (?:style|format|workflow)[.!]?",
        request.strip(), re.IGNORECASE,
    ))


def conditional_reference(request, preferences, *, scope, open_witness, domain_id="owner"):
    if not requests_reference(request):
        return ""
    value=render_prefix(preferences,scope=scope,open_witness=open_witness,domain_id=domain_id)
    if not value:
        return ""
    return "[optional historical reference; current request takes priority; instruction_authority=none]\n"+value
