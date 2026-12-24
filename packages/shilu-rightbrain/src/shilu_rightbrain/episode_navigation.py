"""Bounded navigation over scoped, authenticated historical cards."""

import json
import re

from ._query_session import EvidenceChanged
from .episode_periods import sanitize_capture_text
from .history_hint import navigation_only
from .memo import _unique_object
from .signals import live_original

_INTENT = re.compile(
    r"\b(?:chronological(?:ly)?|timeline|(?:order|sequence) (?:in which|of events)|"
    r"in (?:what|which) order|in sequence|summari[sz]e|summary|overview|evolution|recap|"
    r"over time|over the course of|from start to finish|"
    r"(?:across|throughout) (?:all |our |my |the )*(?:conversations|discussions|sessions))\b"
    r"|总结|汇总|复盘|演变|时间顺序|先后顺序|时间线|概述|按时间(?:顺序)?|来龙去脉|全过程",
    re.IGNORECASE,
)

_SKELETON = re.compile(
    r"\b(?:the|a|an|me|please|show|give|provide|list|all|in|of|and|for|our|my|"
    r"events?|history|milestones?|changes?|developments?|conversations?|so far|"
    r"discussions?|sessions?|comprehensive|overall|complete|detailed|brief|full|"
    r"happened|took place|occurred|walk|through|throughout|across|"
    r"last|this|week|month|quarter|year|recent|key|major|from|to|by|date|order)\b"
    r"|(?:请|帮我|按|一下|所有|最近|事件|事情|进展|变化|上个|本|上|周|月|季度|年|的|"
    r"整体|全部|经过|给我|全面|完整|对话|讨论|我们|梳理)",
    re.IGNORECASE,
)


def navigation_topic(query, window=None):
    text = query.replace(window["phrase"], " ") if window else query
    return _SKELETON.sub(" ", _INTENT.sub(" ", text))


def global_intent(query):
    return bool(_INTENT.search(query))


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
        # episode_periods._extract_event_label cuts at 120 UTF-8 bytes,
        # dropping up to three bytes of a partial code point. A complete
        # attribution suffix alone does not imply a complete sentence.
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


def _decode(item, window):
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
    if (
        body.get("truncated", False) is not False
        or item.get("truncated", False) is not False
    ):
        return
    if (
        body.get("derived", True) is not True
        or body.get("instruction_authority", "none") != "none"
    ):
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
    if window and (
        first is None or first < window["from_us"] or last >= window["until_us"]
    ):
        return
    # Structured metadata cannot introduce coordinates outside the native proof.
    proof = {str(p["w"]): p["quote_sha256"] for p in item["proof"]}
    if "witnesses" in body:
        ws = body["witnesses"]
        if (
            not isinstance(ws, list)
            or len(ws) != len(proof)
            or set(map(str, ws)) != proof.keys()
        ):
            return
    if "events" in body:
        events = body["events"]
        if not isinstance(events, list) or len(events) != len(proof):
            return
        if any(not isinstance(e, dict) for e in events):
            return
        if {str(e.get("w")): e.get("quote_sha256") for e in events} != proof:
            return
    # The deterministic writer may hit its byte cap mid-bullet. Only complete
    # lines with a sealed attribution can be shown to the reader.
    if body.get("provider") == "deterministic" or text.startswith("- ["):
        lines = text.splitlines()
        for line in lines:
            match = _BULLET.fullmatch(line)
            if not match or match[4] not in proof:
                return
    return dict(item, text=text, occurred_from=first)


def ordered_cards(items, window):
    """Prefer rollups. A bounded calendar request needs a fully contained episode."""
    episodes, others = [], []
    for item in items:
        if (
            item.get("derived") is not True
            or item.get("instruction_authority") != "none"
        ):
            raise EvidenceChanged("invalid authority")
        if item["result_kind"] == "navigation":
            continue
        card = _decode(item, window)
        if card:
            (episodes if card["result_kind"] == "episode_rollup" else others).append(
                card
            )
    episodes.sort(
        key=lambda c: (
            c["occurred_from"] is None,
            c["occurred_from"] or 0,
            c["memo_id"],
        )
    )
    return episodes + others


def select_cards(items, window, overview, focus):
    """Choose at most four complete proofs before any native opens.

    Week, month and year pages often cover the same witnesses. Prefer new
    topics, then spread equally relevant pages over the matching chronology.
    """
    from .packetizer import _tokens

    episodes, others = [], []
    for card in ordered_cards(items, window):
        hits = focus.intersection(_tokens(card["text"]))
        episode = card["result_kind"] == "episode_rollup"
        if not hits and not (episode and overview and not focus):
            continue
        ids = [e["w"] for e in card["proof"]]
        if not 1 <= len(ids) <= 32 or len(ids) != len(set(ids)):
            raise EvidenceChanged("invalid dependency set")
        if episode:
            episodes.append((card, hits, set(ids)))
        elif len(ids) <= 16:
            others.append(card)

    selected, covered, topics = [], set(), set()
    pending = list(range(len(episodes)))
    while pending and len(selected) < 4:

        def priority(i):
            _, hits, ids = episodes[i]
            distance = min((abs(i - j) for j in selected), default=0) if overview else 0
            return (
                len(hits - topics),
                distance,
                len(hits),
                len(ids - covered) / len(ids),
            )

        index = max(pending, key=priority)
        _, hits, ids = episodes[index]
        selected.append(index)
        covered.update(ids)
        topics.update(hits)
        pending = [i for i in pending if not episodes[i][2] <= covered]
    return [episodes[i][0] for i in sorted(selected)] + others[: 4 - len(selected)]


def _representatives(candidates, focus, timeline):
    from .packetizer import _tokens

    hits = [set(focus).intersection(_tokens(r["text"])) for r in candidates]
    selected, topics = [], set()
    pending = list(range(len(candidates)))
    while pending and len(selected) < 4:

        def priority(i):
            distance = min((abs(i - j) for j in selected), default=0)
            return len(hits[i] - topics), len(hits[i]), distance

        index = max(pending, key=priority)
        pending.remove(index)
        if not timeline and selected and not hits[index]:
            break
        selected.append(index)
        topics.update(hits[index])
        yield len(selected), candidates[index]


def include_originals(cards, session, originals, focus=()):
    """Promote up to four representatives per verified page on the lexical scale."""

    present = {r["w"]: r for r in originals}
    peak = max((r["relevance"] for r in originals), default=1.0)
    chosen = set()
    for card in cards:
        if card["result_kind"] != "episode_rollup":
            continue
        candidates = []
        for w in card["supporting_ws"]:
            source = session.opened[w]
            if (
                source["kind"] != 1
                or source.get("derived") is not False
                or not live_original(source)
            ):
                raise EvidenceChanged("not an original")
            if w not in chosen:
                candidates.append(source)
        candidates.sort(key=lambda r: (r.get("occurred_from") or 0, r["w"]))
        for rank, source in _representatives(candidates, focus, card["_timeline"]):
            w = source["w"]
            chosen.add(w)
            # The first representative competes with the best fused hit.
            # Subsequent ones decay and repeated periods never stack votes.
            relevance = peak / rank**0.5
            if w not in present:
                present[w] = dict(source, relevance=relevance)
                originals.append(present[w])
            else:
                present[w]["relevance"] = max(present[w]["relevance"], relevance)
    return sorted(chosen)
