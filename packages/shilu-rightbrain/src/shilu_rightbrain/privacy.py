"""Deterministic capture-time privacy filters for disposable right-brain text."""

from __future__ import annotations

import re

_PRIVATE_RE = re.compile(r"<private\b[^>]*>.*?(?:</private\s*>|\Z)", re.IGNORECASE | re.DOTALL)
_PEM_RE = re.compile(
    r"-----BEGIN [^-\r\n]*PRIVATE KEY-----.*?-----END [^-\r\n]*PRIVATE KEY-----",
    re.IGNORECASE | re.DOTALL,
)
_BEARER_RE = re.compile(
    r"\bBearer\s+(?:[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|[A-Za-z0-9._~+/-]{16,}=*)",
    re.IGNORECASE,
)
_AWS_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_GITHUB_RE = re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")
_OPENAI_RE = re.compile(r"\bsk-[A-Za-z0-9][A-Za-z0-9_-]{16,}\b")
_ASSIGNMENT_RE = re.compile(r"(?i)\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret|password)\s*[:=]\s*[^\s,;]+")
_CREDENTIAL_URL_RE = re.compile(
    r"(\b[a-z][a-z0-9+.-]*://)([^\s/@:]+):([^\s/@]+)@",
    re.IGNORECASE,
)


def sanitize_capture_text(text: str) -> str:
    """Remove private blocks and mask high-confidence credentials.

    An unclosed ``<private>`` block is removed through end of input. This is
    deliberately fail-closed because capture text is persisted after this call.
    """
    value = str(text or "")
    value = _PRIVATE_RE.sub("", value)
    value = _PEM_RE.sub("[REDACTED:pem_private_key]", value)
    value = _CREDENTIAL_URL_RE.sub(lambda m: f"{m.group(1)}[REDACTED:credential_url]@", value)
    value = _BEARER_RE.sub("[REDACTED:bearer_token]", value)
    value = _AWS_RE.sub("[REDACTED:aws_access_key_id]", value)
    value = _GITHUB_RE.sub("[REDACTED:github_token]", value)
    value = _OPENAI_RE.sub("[REDACTED:api_key]", value)
    return _ASSIGNMENT_RE.sub("[REDACTED:credential]", value)
