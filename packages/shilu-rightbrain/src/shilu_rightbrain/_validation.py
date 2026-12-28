"""Input guards and duplicate-safe JSON for untrusted wire values."""
import json
from typing import Any

def invalid_if(condition, message, error=ValueError):
    if condition:
        raise error(message)

def require(condition, message):
    invalid_if(not condition, message)

def _unique_object(pairs: list[tuple[str, Any]]) -> dict:
    obj = dict(pairs)
    invalid_if(len(obj) != len(pairs), "duplicate JSON key")
    return obj

def decode_unique(raw):
    return json.loads(raw, object_pairs_hook=_unique_object)
