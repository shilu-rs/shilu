"""Bounded navigation over scoped, authenticated historical cards."""
import re
from ._query_session import EvidenceChanged
from .privacy import sanitize_evidence as sanitize_capture_text
from .history_hint import navigation_only
from ._validation import decode_unique

_BULLET = re.compile(r"(- \[\d{4}-\d\d-\d\d\] )(.+)( \(w=(\d+)\))")
_SENTENCE = re.compile(r"(?<=[.!?])\s+(?=[A-Z])|(?<=[。！？])")

def display_summary(card):
    """Render intact statements only. The sealed text still guides proof selection."""
    text = card["text"]
    if card["result_kind"] != "episode_rollup" or not text.startswith("- ["):
        return text
    kept = []
    for line in text.splitlines():
        if not (match := _BULLET.fullmatch(line)):
            return ""
        label = match[2]
        # A 120-byte cut can drop up to three bytes of a UTF-8 character.
        if (len(label.encode()) >= 117 or label.endswith(("...", "…"))) and not (label.endswith(("。", "！", "？", "!", "?"))
                or (label.endswith(".") and not label.endswith(".."))):
            ends = [m.start() for m in _SENTENCE.finditer(label)]
            if not ends:
                continue
            label = label[: ends[-1]]
        kept.append(match[1] + label + match[3])
    return "\n".join(kept)

def _decode(item, window, granularity):
    """Accept legacy text and structured summaries, never a partial JSON fallback."""
    text, body = item["text"].strip(), {}
    if text.startswith(("{", "[")):
        try:
            body = decode_unique(text)
        except (ValueError, RecursionError):
            return
        if not isinstance(body, dict) or not isinstance(body.get("summary"), str):
            return
        text = body["summary"].strip()
    if granularity and (item["result_kind"] != "episode_rollup" or body.get("granularity") != granularity):
        return
    if (any(obj.get("truncated", False) is not False for obj in (body, item))
            or body.get("derived", True) is not True or body.get("instruction_authority", "none") != "none"):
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
        type(first) is type(last) is int and 0 < first <= last < 253402300800000000):
        return
    if window and (first is None or first < window["from_us"] or last >= window["until_us"]):
        return
    # Structured metadata cannot introduce coordinates outside the native proof.
    proof = {str(p["w"]): p["quote_sha256"] for p in item["proof"]}
    if "witnesses" in body:
        ids = body["witnesses"]
        if not isinstance(ids, list) or len(ids) != len(proof) or set(map(str, ids)) != proof.keys():
            return
    if "events" in body:
        events = body["events"]
        if not isinstance(events, list) or len(events) != len(proof) or any(not isinstance(e, dict) for e in events):
            return
        if {str(e.get("w")): e.get("quote_sha256") for e in events} != proof:
            return
    # Only complete bullets with sealed attribution survive a writer byte cap.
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
        EvidenceChanged.when((item.get("derived") is not True or item.get("instruction_authority") != "none"), "invalid authority")
        if item["result_kind"] == "navigation":
            continue
        if (card := _decode(item, window, granularity)):
            (episodes if card["result_kind"] == "episode_rollup" else others).append(card)
    episodes.sort(key=lambda c: (c["occurred_from"] is None, c["occurred_from"] or 0, c["memo_id"]))
    return episodes + others
