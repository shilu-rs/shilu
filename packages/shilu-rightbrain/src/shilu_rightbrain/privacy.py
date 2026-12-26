"""Deterministic capture-time privacy filters for disposable right-brain text."""

from __future__ import annotations
import json
import os
import re
from collections.abc import Mapping
from typing import Any
from .config import RightBrainConfig

_PRIVATE_RE = re.compile(r"<private\b[^>]*>.*?(?:</private\s*>|\Z)", re.IGNORECASE | re.DOTALL)
_PEM_RE = re.compile(
    r"-----BEGIN [^-\r\n]*PRIVATE KEY-----.*?-----END [^-\r\n]*PRIVATE KEY-----", re.IGNORECASE | re.DOTALL)
_BEARER_RE = re.compile(
    r"\bBearer\s+(?:[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|[A-Za-z0-9._~+/-]{16,}=*)", re.IGNORECASE)
_AWS_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_GITHUB_RE = re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")
_OPENAI_RE = re.compile(r"\bsk-[A-Za-z0-9][A-Za-z0-9_-]{16,}\b")
_ASSIGNMENT_RE = re.compile(r"(?i)\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret|password)\s*[:=]\s*[^\s,;]+")
_CREDENTIAL_URL_RE = re.compile(r"(\b[a-z][a-z0-9+.-]*://)([^\s/@:]+):([^\s/@]+)@", re.IGNORECASE)

def sanitize_capture_text(text: str) -> str:
    """Mask credentials and remove private blocks through EOF when unclosed."""
    value = str(text or "")
    value = _PRIVATE_RE.sub("", value)
    value = _PEM_RE.sub("[REDACTED:pem_private_key]", value)
    value = _CREDENTIAL_URL_RE.sub(lambda m: f"{m.group(1)}[REDACTED:credential_url]@", value)
    value = _BEARER_RE.sub("[REDACTED:bearer_token]", value)
    value = _AWS_RE.sub("[REDACTED:aws_access_key_id]", value)
    value = _GITHUB_RE.sub("[REDACTED:github_token]", value)
    value = _OPENAI_RE.sub("[REDACTED:api_key]", value)
    return _ASSIGNMENT_RE.sub("[REDACTED:credential]", value)

_CREDENTIAL_SOURCE_PATTERNS = (re.compile(r"(?:^|[/\\])\.env(?:\.|$)", re.IGNORECASE),
                               re.compile(r"(?:id_rsa|id_ed25519|\.pem$|\.p12$|\.key$|keychain|credentials?\.(?:json|ya?ml|toml|txt)|secrets?\.(?:json|ya?ml|toml|env))", re.IGNORECASE),
                               re.compile(r"embedding-token|api[_-]?key|oauth[_-]?token", re.IGNORECASE))

_PRIVATE_TAG = re.compile(r"<(/?)private\b[^>]*(?:>|\Z)", re.IGNORECASE)
_SECRET_FIELD = re.compile(
    r"""(?ix)(?<![a-z0-9])(?:api[_-]?key|access[_-]?token|refresh[_-]?token|pass(?:word|wd)|"""
    r"""(?:oauth|auth)[_-]?token|client[_-]?secret|secret|authorization|cookie)\b["']?\s*[:=]\s*"""
    r"""(?:"(?:[^"\\]|\\[\s\S])*(?:"|\\?\Z)|'(?:[^'\\]|\\[\s\S])*(?:'|\\?\Z)|[^\r\n]+)"""
)
_PEM_START = re.compile(r"-----BEGIN [^-\r\n]*PRIVATE KEY-----", re.IGNORECASE)

def sanitize_evidence(text: str) -> str:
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
    return sanitize_capture_text(_SECRET_FIELD.sub("[REDACTED:credential]", visible))

def is_excluded_witness(row: Mapping[str, Any], config: RightBrainConfig) -> bool:
    """Physically exclude configured isolated roots, private/companion namespaces, and credential-bearing sources."""
    extra = os.environ.get("SHILU_EXCLUDED_ROOTS", "").split(os.pathsep)
    roots = tuple(r for r in (*config.episode_map.excluded_roots, *(s.strip() for s in extra)) if r)
    ns_low = str(row.get("namespace") or "").casefold()
    if any(term in ns_low for term in ("companion", "partner", "credential")):
        return True
    for key in ("source", "path", "namespace", "logical"):
        value = str(row.get(key) or "")
        if value.startswith(roots) or any(pat.search(value) for pat in _CREDENTIAL_SOURCE_PATTERNS):
            return True
    return False

def _attribution(value: Any) -> str:
    # Removing a private span must not join fragments into "owner" or "direct".
    if not isinstance(value, str) or not value.strip() or sanitize_evidence(value) != value:
        return "unknown"
    return value.strip()

def audience_reference(row: Mapping[str, Any]) -> str:
    value = row.get("audience_ref") or row.get("audience")
    if isinstance(value, (tuple,list)):
        clean = [_attribution(v) for v in value]
        if not clean or "unknown" in clean:
            return "unknown"
        return clean[0] if len(clean) == 1 else json.dumps(clean,ensure_ascii=False,separators=(",",":"))
    return _attribution(value)


def evidence_ranges(text: str):
    """Yield disjoint literal substrings. Never turn a masking label into evidence."""
    if _PRIVATE_TAG.search(text):
        return
    stop = match.start() if (match := _PEM_START.search(text)) else len(text)
    patterns = (_SECRET_FIELD, _CREDENTIAL_URL_RE, _BEARER_RE, _AWS_RE, _GITHUB_RE, _OPENAI_RE, _ASSIGNMENT_RE)
    start = 0
    for left, right in sorted(m.span() for pattern in patterns for m in pattern.finditer(text, 0, stop)):
        if left > start:
            yield start, text[start:left]
        start = max(start, right)
    if start < stop:
        yield start, text[start:stop]
