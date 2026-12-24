"""Bounded read algebra over a single, scoped, pinned Shilu snapshot."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path

from ._query_session import EvidenceChanged, _Advance, _BoundedSession, _Session
from ._turn_window import neighbors, verify_turn
from .episode_navigation import display_summary, ordered_cards
from .history_hint import observation
from .packetizer import _tokens, assemble_evidence_packet, route_query
from .relative_time import parse_relative_time
from .signals import live_original


_INTENT = re.compile(
    r"\b(?:chronological(?:ly)?|timeline|(?:order|sequence) (?:in which|of events)|"
    r"in (?:what|which) order|in sequence|summari[sz]e|summary|overview|evolution|recap|"
    r"over time|over the course of|from start to finish|"
    r"(?:across|throughout) (?:all |our |my |the )*(?:conversations|discussions|sessions))\b"
    r"|总结|汇总|复盘|演变|时间顺序|先后顺序|时间线|概述|按时间(?:顺序)?|来龙去脉|全过程", re.IGNORECASE,
)

_SKELETON = re.compile(
    r"\b(?:the|a|an|me|please|show|give|provide|list|all|in|of|and|for|our|my|"
    r"events?|history|milestones?|changes?|developments?|conversations?|so far|"
    r"discussions?|sessions?|comprehensive|overall|complete|detailed|brief|full|"
    r"happened|took place|occurred|walk|through|throughout|across|"
    r"last|this|week|month|quarter|year|recent|key|major|from|to|by|date|order)\b"
    r"|(?:请|帮我|按|一下|所有|最近|事件|事情|进展|变化|上个|本|上|周|月|季度|年|的|"
    r"整体|全部|经过|给我|全面|完整|对话|讨论|我们|梳理)", re.IGNORECASE,
)


def navigation_topic(query, window=None):
    text = query.replace(window["phrase"], " ") if window else query
    return _SKELETON.sub(" ", _INTENT.sub(" ", text))


def global_intent(query):
    return bool(_INTENT.search(query))


def _vocabulary(words):
    return frozenset(words.split())


_STOP = _vocabulary(
    """
    how where when what why who which did do does was were have has had are can could
    would their about tell me his her she he they it my us you your s
    """
)
_TEMPORAL = re.compile(
    r"(?<!\d)\d{4}[-/年]\d{1,2}|日期|何时|最早|最晚|先后|随后|之后|上次|下一次|[本上下](?:周|个?月|季度)|前天|近.{1,4}[天周]|\b(?:current|latest|recent|last|before|since|after|past|during|first|next|previous|subsequent|earliest|between|previously|over time)\b",
    re.IGNORECASE,
)
_MULTI = re.compile(r"\b(?:and then|following|compare|what else|why|how did|and)\b|然后|比较|另外|分别|为什么", re.IGNORECASE)
_ALIAS = {
    "deployment": "release 部署", "meeting": "会议", "deadline": "due 截止日期", "会议": "meeting", "合同": "contract",
    "发布": "deployment", "截止日期": "deadline", "salary": "compensation", "job": "employment",
    "birthday": "birth date",
}


def _terms(text):
    return {x for x in _tokens(text) if x not in _STOP}


def _window(query, now):
    if now is None:
        return None
    if now.utcoffset() is None:
        raise ValueError("calendar queries need a timezone-aware anchor")
    span = parse_relative_time(query, now, use_model=False)
    if not span:
        return None
    return {
        "from_us": span.start_utc_us, "until_us": span.end_utc_us, "anchor": now.isoformat(),
        "timezone": span.tz_name, "phrase": span.matched_text,
    }


_QUOTED = re.compile(r'"([^"\n]+)"|(?<!\w)\'([^\n]+?)\'(?!\w)|“([^”\n]+)”|‘([^’\n]+)’|「([^」\n]+)」')


def should_early_stop(query, opened, window=None):
    """Fast path before any expansion, memo lookup, or second retrieval."""
    if (
        not opened or window or route_query(query) in {"enumeration", "temporal"} or global_intent(query)
        or (_QUOTED.search(query) and route_query(query) != "exact_code") or _TEMPORAL.search(query)
        or _MULTI.search(query)
    ):
        return False
    wanted = _terms(query)
    return bool(wanted and wanted <= _terms(opened[0]["text"]))


_GENERIC = _vocabulary(
    """
    i m don t some any good great really more best ways way help tell people something
    find get use make want need recommend recommendations suggest ideas advice would like
    should could think also suitable for with please suggestion this that feel been can
    try different new know better simple easy other about much most kind trying
    interested
    """
)


def _variants(query, probe=()):
    """Use content-bearing query terms, not a cosmetic spelling change.

    A non-ASCII apostrophe does not turn an English question into a CJK query.
    Keep missing topic terms in preference to words repeated in both top hits.
    """
    topic = navigation_topic(query) if global_intent(query) else query
    words = list(dict.fromkeys(t for t in _tokens(topic) if t not in _STOP and t not in _GENERIC))
    cjk = bool(re.search(r"[\u3400-\u9fff]", query))
    if not words or route_query(query) == "exact_code":
        return []
    if cjk:
        compact = re.sub(r"请问|麻烦|能不能|是什么|什么时候|有哪些|一下", " ", topic).strip()
        focus = compact
    else:
        compact = " ".join(words)
        seen = [_terms(hit["text"]) for hit in probe]
        priority = sorted(words, key=lambda t: (sum(t in tokens for tokens in seen), -len(t)))
        chosen = set(priority[: min(5, max(2, len(words) // 2))])
        focus = " ".join(w for w in words if w in chosen)
    aliases = [v for k, v in _ALIAS.items() if k in words or (not k.isascii() and k in query)]
    attempts = [compact, " ".join([focus, *aliases])]
    quotes = list(_QUOTED.finditer(query))
    if len(quotes) > 1:
        # Retrieve the shared setup separately from the alternatives. Give
        # every option the same treatment, independent of order or labels.
        stem = query[: quotes[0].start()].strip()
        options = [m.group(m.lastindex) for m in quotes]
        attempts = [stem, " ".join(options), *attempts]
    elif quotes:
        match = quotes[0]
        attempts.insert(0, match.group(match.lastindex))
    result = []
    fingerprints = {tuple(_tokens(query))}
    for candidate in attempts:
        terms = tuple(_tokens(candidate))
        if terms and terms not in fingerprints:
            result.append(candidate)
            fingerprints.add(terms)
    return result[:2]


def _merge(channels, limit):
    scores = defaultdict(float)
    coords = {}
    for i, channel in enumerate(channels):
        for rank, row in enumerate(channel):
            w = row["w"]
            if w in coords and coords[w]["quote_sha256"] != row["quote_sha256"]:
                raise EvidenceChanged("inconsistent index")
            coords[w] = row
            # Two rewrites often repeat each other. Keep the first native
            # hits competitive even when neither rewrite contains their terms.
            if len(channels) == 1:
                scores[w] += 1.25 / (61 + rank)
            elif i == 0:
                scores[w] += 1.25 / (61 + rank) + 0.022 / (1 + rank)
            else:
                scores[w] += 0.60 / (61 + rank)
    return [(coords[w], scores[w] * 100) for w in sorted(scores, key=lambda w: (-scores[w], w))[:limit]]


def _context(session, ranked, limit, expanded, calendar, *, probes=None):
    probes = {} if probes is None else probes
    scores = {row["w"]: score for row, score in ranked}
    # Keep directly matching in-window originals available to the byte planner
    # even when isolated calendar hits fall outside the global fusion cut.
    for row in calendar:
        if len(scores) < 2 * limit:
            scores.setdefault(row["w"], 1.0)
    for rank, (row, score) in enumerate(ranked):
        if len(scores) >= limit * 3:
            break
        radius = 2 if expanded and rank < 3 else 1
        near = neighbors(session, row, probes, radius)
        for wid in near:
            if len(scores) < limit * 3:
                direct = wid in row["context_ws"]
                weight = (0.90 if direct else 0.80) if expanded and rank < 3 else 0.60
                scores[wid] = max(scores.get(wid, 0), score * weight)
    return scores


def _original(row):
    return (
        type(row.get("kind")) is int and row["kind"] == 1 and row.get("derived") is False and live_original(row)
    )


def locate_multi(host, queries, *, limit=40, namespaces=None, known_at=None):
    if (isinstance(queries, (str, bytes)) or not 1 <= len(queries) <= 3 or not 1 <= limit <= 64):
        raise ValueError("bounded query list required")
    session = _Session(host, namespaces, known_at)
    return [session.locate(q, limit) for q in queries]


def select_cards(items, window, overview, focus):
    """Prefer new topics, then spread equally relevant proofs over the chronology."""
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

    picks = _spread(episodes, overview, pages=True)
    return [episodes[i][0] for i in sorted(picks)] + others[:4 - len(picks)]


def _spread(entries, timeline, *, pages=False):
    """Choose up to four nonredundant pages or representatives, preserving tie order."""
    chosen, topics, covered = [], set(), set()
    pending = list(range(len(entries)))

    def priority(i):
        _, hits, ids = entries[i]
        distance = min((abs(i - j) for j in chosen), default=0)
        novel = len(hits - topics)
        if pages:
            return novel, distance if timeline else 0, len(hits), len(ids - covered) / len(ids)
        return novel, len(hits), distance

    while pending and len(chosen) < 4:
        index = max(pending, key=priority)
        _, hits, ids = entries[index]
        if not pages and not timeline and chosen and not hits:
            break
        chosen.append(index)
        topics.update(hits)
        if pages:
            covered.update(ids)
            pending = [i for i in pending if not entries[i][2] <= covered]
        else:
            pending.remove(index)
    return chosen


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
            if (source["kind"] != 1 or source.get("derived") is not False or not live_original(source)):
                raise EvidenceChanged("not an original")
            if w not in chosen:
                candidates.append(source)
        candidates.sort(key=lambda r: (r.get("occurred_from") or 0, r["w"]))
        entries = [(r, set(focus).intersection(_tokens(r["text"])), None) for r in candidates]
        for rank, i in enumerate(_spread(entries, card["_timeline"]), 1):
            source = candidates[i]
            w = source["w"]
            chosen.add(w)
            # Decay within each page. Repeated periods never stack votes.
            relevance = peak / rank**0.5
            if w not in present:
                present[w] = dict(source, relevance=relevance)
                originals.append(present[w])
            else:
                present[w]["relevance"] = max(present[w]["relevance"], relevance)
    return sorted(chosen)


def _focus(query, window):
    topic = navigation_topic(query, window) if global_intent(query) else query
    return _terms(topic) - _GENERIC


def _cards(session, client, query, window=None):
    # A matching witness number and quote do not establish physical identity.
    from .memo import MemoClient

    if not isinstance(client, MemoClient):
        raise EvidenceChanged("a scoped native memo client is required")
    binding = getattr(session.host, "store", session.host)
    if any(
        getattr(binding, name, None) is None or Path(getattr(binding, name)).resolve(strict=True)
        != Path(client._prefix[index]).resolve(strict=True)
        for index, name in ((0, "binary"), (2, "db"), (4, "trust"))
    ):
        raise EvidenceChanged("foreign memo client")
    for grants in (session.bounds.get("namespaces"), getattr(getattr(binding, "plan", None), "namespaces", None)):
        if grants is not None and not set(client.namespaces).issubset(grants):
            raise EvidenceChanged("memo grants would widen the query")
    # Never attach a newer memo to an as-of query.
    if "known_at" in session.bounds:
        return []
    result = []
    overview = global_intent(query)
    focus = _focus(query, window)
    items = list(client.view(limit=100)["items"])
    if len(items) == 100:
        # Bounded topic-specific lookups can reach beyond newer decision rows.
        topic = re.sub(
            r"请问|上次|这次|什么时候|是什么|什么|有哪些|一下|的", " ", navigation_topic(query, window) if overview else query,
        )
        terms = dict.fromkeys(t for t in _tokens(topic) if t not in _STOP | _GENERIC | {"regarding", "concerning"})
        probes = sorted(terms, key=len, reverse=True)
        if overview:
            # Generic overviews have no lexical probe. Seek rollup pages even
            # behind a full page of newer single-witness operator decisions.
            probes.insert(0, '"episode_id"')
        known = {item["memo_id"] for item in items}
        for term in probes[:4]:
            for hit in client.view(query=term, limit=32)["items"]:
                if hit["memo_id"] not in known:
                    items.append(hit)
                    known.add(hit["memo_id"])
    for card in select_cards(items, window, overview, focus):
        proof = card["proof"]
        ids = [e["w"] for e in proof]
        sources = session.open(ids)
        if any(x["quote_sha256"] != y["quote_sha256"] for x, y in zip(sources, proof, strict=True)):
            raise EvidenceChanged("memo proof does not match current source")
        if not all(map(_original, sources)):
            continue
        result.append(
            dict(
                card, supporting_ws=ids, _timeline=overview and card["result_kind"] == "episode_rollup",
                revocation_epoch=session.stamp[1], **observation(card["text"], sources),
            )
        )
    return result


_ADVICE = re.compile(
    r"\b(?:recommend(?:ations?)?|suggest(?:ions?)?|advice|tips|should I|help me choose)\b"
    r"|推荐|给我.{0,5}建议|帮我选|有什么好办法", re.IGNORECASE,
)
_RECALL = re.compile(
    r"\b(?:did|previous(?:ly)?|remind|already|earlier|yesterday|last time)\b|之前|上次|昨天|曾经|还记得", re.IGNORECASE,
)


def _advice_prior(query, row):
    # Personalization depends on first-person constraints. Never convert a
    # source role into a claim of ownership, direct access or authority.
    if (
        row.get("actor") in ("owner", "user") and row.get("forward_origin") in (None, "", "unknown")
        and _ADVICE.search(query) and not _RECALL.search(query)
    ):
        return 2.0
    return 1.0


def execute_query(host, query, *, now=None, max_bytes=16000, limit=40,
                  max_rounds=3, memo_client=None, episode_mode="navigation",
                  binding=None, namespaces=None, known_at=None,
                  bounded_originals=False):
    """A trusted binding() may attest a stable store, domain and grant generation.

    Without it, all snapshot movement fails closed. Only an ordinary append
    permits one restart, with entirely fresh requests and no cursor reuse.
    bounded_originals requires a pinned host with explicit grants and clocks.
    It admits only whole original records of at most 8192 bytes.
    """
    if type(bounded_originals) is not bool:
        raise TypeError("bounded_originals must be boolean")
    if isinstance(namespaces, (str, bytes)):
        raise TypeError("namespace list required")
    scope = tuple(namespaces) if namespaces is not None else None
    if bounded_originals and binding is not None:
        raise ValueError("pinned originals cannot restart")
    generation = binding() if binding is not None else None
    if binding is not None and (type(generation) not in (str, bytes) or not generation):
        raise EvidenceChanged("missing binding identity")
    required = None
    for attempt in range(2):
        try:
            result = _execute_once(host, query, now=now, max_bytes=max_bytes, limit=limit,
                                   max_rounds=max_rounds, memo_client=memo_client, episode_mode=episode_mode,
                                   namespaces=scope, known_at=known_at, expected=required,
                                   bounded_originals=bounded_originals)
        except _Advance as change:
            if attempt or binding is None or binding()!=generation:
                raise
            required = change.stamp
            continue
        if binding is not None and binding()!=generation:
            raise EvidenceChanged("authority changed during read")
        if attempt:
            result["trace"]["restarts"] = attempt
        return result
    raise EvidenceChanged("unstable snapshot")


def _execute_once(
    host, query, *, now=None, max_bytes=16000, limit=40, max_rounds=3, memo_client=None, episode_mode="navigation",
    bounded_originals=False, expected=None, namespaces=None, known_at=None,
):
    """Share one whole-original retrieval plan across memo modes."""
    if episode_mode not in ("off", "navigation", "full"):
        raise ValueError("invalid episode_mode")
    if not (type(max_rounds) is int and 1 <= max_rounds <= 3 and type(limit) is int and 1 <= limit <= 64):
        raise ValueError("query bounds")
    if (
        not isinstance(query, str) or not query.strip() or len(query.encode()) > 4096
        or not 1 <= max_bytes <= 65536
    ):
        raise ValueError("query or byte budget")
    if bounded_originals:
        if memo_client is not None:
            raise ValueError("pinned originals only")
        session = _BoundedSession(host, namespaces, known_at)
    else:
        session = _Session(host, namespaces, known_at)
    anchor = _window(query, now)
    channels = [session.locate(query, limit)]
    if expected is not None and session.stamp != expected:
        raise EvidenceChanged("snapshot changed during recovery")
    queries = [query]
    rounds = [{"op": "locate", "count": len(channels[0])}]
    probe = [r for r in session.open([hit["w"] for hit in channels[0][:2]]) if _original(r)]
    stopped = should_early_stop(query, probe, anchor)
    if not stopped and max_rounds > 1:
        variants = _variants(query, probe)
        if anchor:
            channels.append(
                session.locate(
                    query, limit, time_from=anchor["from_us"], time_to=anchor["until_us"] - 1, strict_time=True,
                )
            )
            queries.append(query)
            rounds.append({"op": "calendar", "count": len(channels[-1])})
        for variant in variants:
            if len(channels) >= max_rounds:
                break
            if len(variant.encode()) > 4096:
                continue
            channels.append(session.locate(variant, limit))
            queries.append(variant)
            rounds.append({"op": "lexical", "count": len(channels[-1])})
    probes = {}
    ranked = _merge(channels, limit)
    expanded = not stopped and max_rounds > 1
    scores = _context(session, ranked, limit, expanded, channels[1] if anchor and expanded else [], probes=probes)
    direct = {r["w"] for r in channels[0][:2]}
    originals = []
    for row in session.open(list(scores)):
        if row["w"] in probes:
            verify_turn(probes[row["w"]], row)
        if not _original(row):
            continue
        relevance = scores[row["w"]]
        if expanded and row["w"] not in direct and row["actor"] == "assistant":
            # Long adjacent replies are navigation candidates. Preserve the two
            # strongest direct matches and moderate the byte cost of the rest.
            relevance /= max(1.0, row["length"] / 1024) ** 0.5
        if expanded:
            relevance *= _advice_prior(query, row)
        originals.append(dict(row, relevance=relevance))
    if any(
        row["quote_sha256"] != session.opened[row["w"]]["quote_sha256"]
        for row, _ in ranked if row["w"] not in session.excluded
    ):
        raise EvidenceChanged("locate/open mismatch")
    # Freeze before memo reads, context promotion or packet planning.
    lexical_ws = [r["w"] for r in originals]
    snapshot = {"cursor": session.stamp[0], "revocation_epoch": session.stamp[1], "searchable_s": session.stamp[2]}
    cards = (
        _cards(session, memo_client, query, anchor)
        if episode_mode != "off" and memo_client is not None and expanded
        else []
    )
    episode_ws = (include_originals(cards, session, originals, _focus(query, anchor)) if cards else [])
    cards = (
        [dict(card, text=text) for card in cards if (text := display_summary(card))]
        if episode_mode == "full"
        else []
    )
    tz = now.tzinfo if now is not None else UTC
    packet = assemble_evidence_packet(
        query, originals, cards, max_bytes, now=now, timezone_name=tz, plan_derived=True,
        revocation_epoch=session.stamp[1], explain=True,
    )
    cited = []
    for row in packet["left_witnesses"]:
        stamp = row.get("occurred_from")
        if stamp is not None:
            local = datetime.fromtimestamp(stamp / 1e6, UTC).astimezone(tz)
            span = _window(row["text"], local)
            if span:
                cited.append(dict(span, w=row["w"], quote_sha256=row["quote_sha256"]))
    if originals or cards:
        delivered = packet["left_witnesses"] or originals
        check = session.opened[delivered[0]["w"]] if delivered else next(iter(session.opened.values()))
        final = session.request("open", witness=check["w"], length=8)
        if len(final["evidence"]) != 1:
            raise EvidenceChanged("missing final probe")
        verify_turn(final["evidence"][0], check)
    packet["unknown_after_erasure"] = session.unknown_after_erasure
    packet["trace"] = {
        "rounds": rounds, "early_stop": stopped, "input_root": session.stamp[0],
        "revocation_epoch": session.stamp[1], "calendar_anchor": anchor, "utterance_anchors": cited,
        "calls": session.calls, "candidate_ws": lexical_ws, "lexical_candidate_ws": lexical_ws.copy(),
        "lexical_round_ws": [[hit["w"] for hit in channel] for channel in channels],
        "lexical_query_sha256": [
            hashlib.sha256(q.encode()).hexdigest() for q in queries
        ], "snapshot": snapshot, "episode_ws": episode_ws, "unknown_after_erasure": session.unknown_after_erasure,
        "conflict": session.conflict,
    }
    if bounded_originals or session.excluded:
        packet["trace"]["excluded"] = session.excluded
    return packet
