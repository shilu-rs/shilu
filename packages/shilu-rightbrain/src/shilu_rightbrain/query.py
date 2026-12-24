"""Bounded read algebra over a single, scoped, pinned Shilu snapshot."""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime
from pathlib import Path

from ._query_ranking import _context, _merge
from ._query_session import EvidenceChanged, _Advance, _BoundedSession, _Session
from ._turn_window import verify_turn
from .episode_navigation import (
    display_summary,
    global_intent,
    include_originals,
    navigation_topic,
    select_cards,
)
from .evidence_set import EvidenceSet, SpanSession, proof
from .history_hint import observation
from .packetizer import _tokens, assemble_evidence_packet, route_query
from .relative_time import parse_relative_time
from .signals import live_original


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
_MULTI = re.compile(
    r"\b(?:and then|following|compare|what else|why|how did|and)\b|然后|比较|另外|分别|为什么",
    re.IGNORECASE,
)
_ALIAS = {
    "deployment": "release 部署",
    "meeting": "会议",
    "deadline": "due 截止日期",
    "会议": "meeting",
    "合同": "contract",
    "发布": "deployment",
    "截止日期": "deadline",
    "salary": "compensation",
    "job": "employment",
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
        "from_us": span.start_utc_us,
        "until_us": span.end_utc_us,
        "anchor": now.isoformat(),
        "timezone": span.tz_name,
        "phrase": span.matched_text,
    }


_QUOTED = re.compile(
    r'"([^"\n]+)"|(?<!\w)\'([^\n]+?)\'(?!\w)|“([^”\n]+)”|‘([^’\n]+)’|「([^」\n]+)」'
)


def should_early_stop(query, opened, window=None):
    """Fast path before any expansion, memo lookup, or second retrieval."""
    if (
        not opened
        or window
        or route_query(query) in {"enumeration", "temporal"}
        or global_intent(query)
        or (_QUOTED.search(query) and route_query(query) != "exact_code")
        or _TEMPORAL.search(query)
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
    words = list(
        dict.fromkeys(t for t in _tokens(topic) if t not in _STOP and t not in _GENERIC)
    )
    cjk = bool(re.search(r"[\u3400-\u9fff]", query))
    if not words or route_query(query) == "exact_code":
        return []
    if cjk:
        compact = re.sub(
            r"请问|麻烦|能不能|是什么|什么时候|有哪些|一下", " ", topic
        ).strip()
        focus = compact
    else:
        compact = " ".join(words)
        seen = [_terms(hit["text"]) for hit in probe]
        priority = sorted(
            words, key=lambda t: (sum(t in tokens for tokens in seen), -len(t))
        )
        chosen = set(priority[: min(5, max(2, len(words) // 2))])
        focus = " ".join(w for w in words if w in chosen)
    aliases = [
        v for k, v in _ALIAS.items() if k in words or (not k.isascii() and k in query)
    ]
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


def _original(row):
    return (
        type(row.get("kind")) is int
        and row["kind"] == 1
        and row.get("derived") is False
        and live_original(row)
    )


def locate_multi(host, queries, *, limit=40, namespaces=None, known_at=None):
    if (
        isinstance(queries, (str, bytes))
        or not 1 <= len(queries) <= 3
        or not 1 <= limit <= 64
    ):
        raise ValueError("bounded query list required")
    session = _Session(host, namespaces, known_at)
    return [session.locate(q, limit) for q in queries]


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
        getattr(binding, name, None) is None
        or Path(getattr(binding, name)).resolve(strict=True)
        != Path(client._prefix[index]).resolve(strict=True)
        for index, name in ((0, "binary"), (2, "db"), (4, "trust"))
    ):
        raise EvidenceChanged("foreign memo client")
    for grants in (
        session.bounds.get("namespaces"),
        getattr(getattr(binding, "plan", None), "namespaces", None),
    ):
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
            r"请问|上次|这次|什么时候|是什么|什么|有哪些|一下|的",
            " ",
            navigation_topic(query, window) if overview else query,
        )
        terms = dict.fromkeys(
            t
            for t in _tokens(topic)
            if t not in _STOP | _GENERIC | {"regarding", "concerning"}
        )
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
        if any(
            x["quote_sha256"] != y["quote_sha256"]
            for x, y in zip(sources, proof, strict=True)
        ):
            raise EvidenceChanged("memo proof does not match current source")
        if not all(map(_original, sources)):
            continue
        result.append(
            dict(
                card,
                supporting_ws=ids,
                _timeline=overview and card["result_kind"] == "episode_rollup",
                revocation_epoch=session.stamp[1],
                **observation(card["text"], sources),
            )
        )
    return result


_ADVICE = re.compile(
    r"\b(?:recommend(?:ations?)?|suggest(?:ions?)?|advice|tips|should I|help me choose)\b"
    r"|推荐|给我.{0,5}建议|帮我选|有什么好办法",
    re.IGNORECASE,
)
_RECALL = re.compile(
    r"\b(?:did|previous(?:ly)?|remind|already|earlier|yesterday|last time)\b|之前|上次|昨天|曾经|还记得",
    re.IGNORECASE,
)


def _advice_prior(query, row):
    # Personalization depends on first-person constraints. Never convert a
    # source role into a claim of ownership, direct access or authority.
    if (
        row.get("actor") in ("owner", "user")
        and row.get("forward_origin") in (None, "", "unknown")
        and _ADVICE.search(query)
        and not _RECALL.search(query)
    ):
        return 2.0
    return 1.0


def execute_query(host, query, *, now=None, max_bytes=16000, limit=40,
                  max_rounds=3, memo_client=None, episode_mode="navigation",
                  span_selection=False, binding=None, namespaces=None, known_at=None,
                  dedup_lexical=False, expand_neighbors=False, bounded_originals=False):
    """A trusted binding() may attest a stable store, domain and grant generation.

    Without it, all snapshot movement fails closed. Only an ordinary append
    permits one restart, with entirely fresh requests and no cursor reuse.
    bounded_originals requires a pinned host with explicit grants and clocks.
    It admits only whole original records of at most 8192 bytes.
    """
    if any(type(flag) is not bool for flag in (dedup_lexical, expand_neighbors, bounded_originals)):
        raise TypeError("query switches must be boolean")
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
                                   max_rounds=max_rounds, memo_client=memo_client,
                                   episode_mode=episode_mode, span_selection=span_selection,
                                   namespaces=scope, known_at=known_at, expected=required,
                                   dedup_lexical=dedup_lexical, bounded_originals=bounded_originals,
                                   expand_neighbors=expand_neighbors)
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
    host,
    query,
    *,
    now=None,
    max_bytes=16000,
    limit=40,
    max_rounds=3,
    memo_client=None,
    episode_mode="navigation",
    span_selection=False,
    dedup_lexical=False,
    bounded_originals=False,
    expand_neighbors=False,
    expected=None,
    namespaces=None,
    known_at=None,
):
    """Share one retrieval plan across memo modes and optional verified ranges.

    span_selection opts into a <=16,000 byte experiment on a range-aware host.
    """
    if episode_mode not in ("off", "navigation", "full"):
        raise ValueError("invalid episode_mode")
    if not (
        type(max_rounds) is int
        and 1 <= max_rounds <= 3
        and type(limit) is int
        and 1 <= limit <= 64
    ):
        raise ValueError("query bounds")
    if (
        not isinstance(query, str)
        or not query.strip()
        or len(query.encode()) > 4096
        or not 1 <= max_bytes <= 65536
    ):
        raise ValueError("query or byte budget")
    if type(span_selection) is not bool or (span_selection and max_bytes > 16000):
        raise ValueError("span selection requires at most 16000 bytes")
    if bounded_originals:
        if span_selection or memo_client is not None:
            raise ValueError("pinned originals only")
        session = _BoundedSession(host, namespaces, known_at)
    else:
        session = (SpanSession if span_selection else _Session)(host, namespaces, known_at)
    anchor = _window(query, now)
    channels = [session.locate(query, limit)]
    if expected is not None and session.stamp != expected:
        raise EvidenceChanged("snapshot changed during recovery")
    queries = [query]
    rounds = [{"op": "locate", "count": len(channels[0])}]
    probe = [
        r for r in session.open([hit["w"] for hit in channels[0][:2]]) if _original(r)
    ]
    stopped = should_early_stop(query, probe, anchor)
    if not stopped and max_rounds > 1:
        variants = _variants(query, probe)
        if anchor:
            channels.append(
                session.locate(
                    query,
                    limit,
                    time_from=anchor["from_us"],
                    time_to=anchor["until_us"] - 1,
                    strict_time=True,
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
    ablations = {}
    if dedup_lexical:
        ablations["dedup_lexical"] = []
    if expand_neighbors:
        ablations["expand_neighbors"] = []
    probes = {}
    ranked = _merge(channels, limit, rounds, ablations.get("dedup_lexical"))
    expanded = not stopped and max_rounds > 1
    scores = _context(
        session, ranked, limit, expanded, channels[1] if anchor and expanded else [],
        probes=probes, windows=ablations.get("expand_neighbors"),
    )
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
    snapshot = {
        "cursor": session.stamp[0],
        "revocation_epoch": session.stamp[1],
        "searchable_s": session.stamp[2],
    }
    cards = (
        _cards(session, memo_client, query, anchor)
        if episode_mode != "off" and memo_client is not None and expanded
        else []
    )
    episode_ws = (
        include_originals(cards, session, originals, _focus(query, anchor))
        if cards
        else []
    )
    cards = (
        [dict(card, text=text) for card in cards if (text := display_summary(card))]
        if episode_mode == "full"
        else []
    )
    tz = now.tzinfo if now is not None else UTC
    evidence = None
    if span_selection:
        evidence = EvidenceSet(max_bytes, tz)
        originals = session.select_ranges(query, originals, evidence)
    packet = assemble_evidence_packet(
        query,
        originals,
        cards,
        max_bytes,
        now=now,
        timezone_name=tz,
        plan_derived=True,
        evidence_set=evidence,
        revocation_epoch=session.stamp[1],
        explain=True,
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
        "rounds": rounds,
        "early_stop": stopped,
        "input_root": session.stamp[0],
        "revocation_epoch": session.stamp[1],
        "calendar_anchor": anchor,
        "utterance_anchors": cited,
        "calls": session.calls,
        "candidate_ws": lexical_ws,
        "lexical_candidate_ws": lexical_ws.copy(),
        "lexical_round_ws": [[hit["w"] for hit in channel] for channel in channels],
        "lexical_query_sha256": [
            hashlib.sha256(q.encode()).hexdigest() for q in queries
        ],
        "snapshot": snapshot,
        "episode_ws": episode_ws,
        "unknown_after_erasure": session.unknown_after_erasure,
        "conflict": session.conflict,
    }
    if bounded_originals or session.excluded:
        packet["trace"]["excluded"] = session.excluded
    if ablations:
        packet["trace"]["ablations"] = ablations
    if span_selection:
        packet["trace"].update(
            ranges=[proof(row) for row in packet["left_witnesses"]],
            reader_bytes=len(packet["packet"].encode()),
            coverage=evidence.coverage(query),
            planning={
                "calls": session.calls,
                "bytes": session.planning_bytes,
                "pages": session.pages,
                "limited": session.limited,
            },
        )
    return packet
