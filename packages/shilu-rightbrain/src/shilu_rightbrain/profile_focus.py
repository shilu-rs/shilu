"""Redaction and byte budgets for focus titles."""

import hashlib
import re

from .config import RightBrainConfig

_SENSITIVE = re.compile(r"(?:¥|￥|\$|€|£|元|块|报价|价格|金额|预算|排期|审批|\d+[./:-]?\d*)", re.I)


def _focus_id(scope: str, title: str) -> str:
    """Retain distinguishing digits in identity, never in display text."""
    original = re.sub(r"\s+", " ", str(title)).strip()
    return hashlib.sha256(f"{scope}\0{original}".encode()).hexdigest()[:32]


def _safe_title(title: str) -> str:
    clean = re.sub(r"\s+", " ", str(title)).strip()
    clean = _SENSITIVE.sub("", clean)
    clean = re.sub(r"[0-9０-９]+", "", clean)
    return re.sub(r"\s{2,}", " ", clean).strip(" ，、:：-—")[:80]


def _trim(text: str, config: RightBrainConfig) -> str:
    raw = text.encode("utf-8")[: config.profile_focus.max_bytes].decode("utf-8", "ignore")
    return raw[: config.profile_focus.max_tokens * 4]
