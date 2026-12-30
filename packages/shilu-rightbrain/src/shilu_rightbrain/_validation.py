"""Input guards and duplicate-safe JSON for untrusted wire values."""
import json, re
from typing import Any

def digest_hex(value): return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value) is not None
def witness_id(w): return type(w) is int and 0 < w < 2**63

def invalid_if(condition, message, error=ValueError):
    if condition: raise error(message)
def require(condition, message): invalid_if(not condition, message)
def _unique_object(pairs: list[tuple[str, Any]]) -> dict:
    obj = dict(pairs)
    invalid_if(len(obj) != len(pairs), "duplicate JSON key")
    return obj
def decode_unique(raw): return json.loads(raw, object_pairs_hook=_unique_object)
EXTERNAL_CHANNELS = {"external_memory", "external_email", "web_clip", "third_party_attachment", "third_party_pdf", "external_chat"}
_ERASURE = ("revoked", "erased", "head_erased", "unknown_after_erasure", "parent_revoked", "parent_erased")

def quarantined(row):
    """Only absent or literal false erasure markers allow body disclosure."""
    return any(row.get(key, False) is not False for key in _ERASURE)

def redact_quarantined(frame):
    """Keep witness order for batch accounting. Strip both wire encodings before caching."""
    for i, row in enumerate(frame["evidence"]):
        if quarantined(row):
            frame["unknown_after_erasure"] = True
            frame["evidence"][i] = {k: v for k, v in row.items() if k not in (
                "text", "bytes_hex", "excerpt", "quote", "content", "body", "raw", "neighbors", "_rendered_override")}
    return frame
