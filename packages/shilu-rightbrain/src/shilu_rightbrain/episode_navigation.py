"""Bounded navigation over scoped, authenticated historical cards."""

import json
import re

from ._query_session import EvidenceChanged
from .privacy import sanitize_evidence as sanitize_capture_text
from .history_hint import navigation_only
from .memo import _unique_object

_BULLET = re.compile(r"(- \[\d{4}-\d\d-\d\d\] )(.+)( \(w=(\d+)\))")
_SENTENCE = re.compile(r"(?<=[.!?])\s+(?=[A-Z])|(?<=[。！？])")


def display_summary(card):
    """Render intact statements only. The sealed text still guides proof selection."""
    text = card["text"]
    if card["result_kind"] != "episode_rollup" or not text.startswith("- ["):
        return text
    kept = []
    for line in text.splitlines():
        match = _BULLET.fullmatch(line)
        if not match:
            return ""
        label = match[2]
        # A 120-byte cut can drop up to three bytes of a UTF-8 character.
        if (
            len(label.encode()) >= 117 or label.endswith(("...", "…"))
        ) and not (label.endswith(("。", "！", "？", "!", "?"))
                   or (label.endswith(".") and not label.endswith(".."))):
            ends = [m.start() for m in _SENTENCE.finditer(label)]
            if not ends:
                continue
            label = label[: ends[-1]]
        kept.append(match[1] + label + match[3])
    return "\n".join(kept)


def _decode(item, window, granularity):
    """Accept legacy text and structured summaries, never a partial JSON fallback."""
    text = item["text"].strip()
    body = {}
    if text.startswith(("{", "[")):
        try:
            body = json.loads(text, object_pairs_hook=_unique_object)
        except (ValueError, RecursionError):
            return
        if not isinstance(body, dict) or not isinstance(body.get("summary"), str):
            return
        text = body["summary"].strip()
    if granularity and (item["result_kind"] != "episode_rollup" or body.get("granularity") != granularity):
        return
    if (body.get("truncated", False) is not False or item.get("truncated", False) is not False):
        return
    if (body.get("derived", True) is not True or body.get("instruction_authority", "none") != "none"):
        return
    try:
        text.encode()
    except UnicodeError:
        return
    text = sanitize_capture_text(text).strip()
    if not navigation_only(text) or text.endswith(("…", "...")):
        return
    if item["result_kind"] != "episode_rollup":
        return dict(item, text=text)

    first = body.get("occurred_from")
    last = body.get("occurred_to", first)
    if (first is not None or last is not None) and not (
        type(first) is type(last) is int and 0 < first <= last < 253402300800000000
    ):
        return
    if window and (first is None or first < window["from_us"] or last >= window["until_us"]):
        return
    # Structured metadata cannot introduce coordinates outside the native proof.
    proof = {str(p["w"]): p["quote_sha256"] for p in item["proof"]}
    for field in ("witnesses", "events"):
        if field not in body:
            continue
        values = body[field]
        if not isinstance(values, list) or len(values) != len(proof):
            return
        if field == "witnesses":
            if set(map(str, values)) != proof.keys():
                return
        elif {str(e.get("w")): e.get("quote_sha256") for e in values if isinstance(e, dict)} != proof:
            return
    # The deterministic writer may hit its byte cap mid-bullet. Only complete
    # lines with a sealed attribution can be shown to the reader.
    if body.get("provider") == "deterministic" or text.startswith("- ["):
        for line in text.splitlines():
            match = _BULLET.fullmatch(line)
            if not match or match[4] not in proof:
                return
    return dict(item, text=text, occurred_from=first)


def ordered_cards(items, window, *, granularity=None):
    """Prefer rollups. A bounded calendar request needs a fully contained episode."""
    episodes, others = [], []
    for item in items:
        if (item.get("derived") is not True or item.get("instruction_authority") != "none"):
            raise EvidenceChanged("invalid authority")
        if item["result_kind"] == "navigation":
            continue
        card = _decode(item, window, granularity)
        if card:
            (episodes if card["result_kind"] == "episode_rollup" else others).append(card)
    episodes.sort(key=lambda c: (c["occurred_from"] is None, c["occurred_from"] or 0, c["memo_id"]))
    return episodes + others
