"""Bounded read algebra over a single, scoped, pinned Shilu snapshot."""
from __future__ import annotations
import re
from collections import defaultdict
from datetime import UTC, datetime
from ._query_session import EvidenceChanged, _Advance, _BoundedSession, _Session
from ._turn_window import neighbors, verify_turn
from .packetizer import _tokens, assemble_evidence_packet, route_query
from .relative_time import parse_relative_time
from ._primitives import live_original, sha
from ._validation import witness_id, invalid_if
_INTENT = re.compile(r"\b(?:chronological(?:ly)?|timeline|(?:order|sequence) (?:in which|of events)|"
                     r"in (?:what|which) order|in sequence|summari[sz]e|summary|overview|evolution|recap|" r"over time|over the course of|from start to finish|"
    r"(?:across|throughout) (?:all |our |my |the )*(?:conversations|discussions|sessions))\b" r"|总结|汇总|复盘|演变|时间顺序|先后顺序|时间线|概述|按时间(?:顺序)?|来龙去脉|全过程", re.IGNORECASE)
_SKELETON = re.compile(r"\b(?:the|a|an|me|please|show|give|provide|list|all|in|of|and|for|our|my|"
                       r"events?|history|milestones?|changes?|developments?|conversations?|so far|"
                       r"discussions?|sessions?|comprehensive|overall|complete|detailed|brief|full|"
                       r"happened|took place|occurred|walk|through|throughout|across|" r"last|this|week|month|quarter|year|recent|key|major|from|to|by|date|order)\b"
                       r"|(?:请|帮我|按|一下|所有|最近|事件|事情|进展|变化|上个|本|上|周|月|季度|年|的|" r"整体|全部|经过|给我|全面|完整|对话|讨论|我们|梳理)", re.IGNORECASE)

def retrieval_query(question: str, *, max_bytes: int = 4096) -> str:
    """Keep the final task and choices together, independent of the reader prompt."""
    invalid_if(type(max_bytes) is not int or max_bytes < 1, "invalid retrieval budget")
    markers = list(re.finditer(r"(?im)^\s*(?:#+\s*)?(?:(?:final|actual|real|user)\s+)?(?:question|query|input|task|q|user|your turn|问题|提问|用户)\s*\d*\s*[:：]", question))
    if markers and (len(markers) > 1 or re.search(r"(?i)example|示例|answer\s*:", question[:markers[-1].start()])):
        question = question[markers[-1].end():].strip() or question
    raw = question.encode()
    if len(raw) <= max_bytes or max_bytes <= 2: return raw[:max_bytes].decode(errors="ignore")
    head = (max_bytes - 1) // 2
    return (raw[:head].decode(errors="ignore") + " " + raw[head + 1 - max_bytes:].decode(errors="ignore")).strip()

def is_whole_summary_query(question: str) -> bool:
    topic = retrieval_query(question)
    return bool(re.search(r"(?i)\b(?:summari[sz]e|summary|synopsis|overview)\b|总结|概括|摘要", topic)
                and re.search(r"(?i)\b(?:book|novel|document|story|report|text|whole|entire)\b|全书|全文|整本|文档|小说", topic))

def navigation_topic(query, window=None):
    text = query.replace(window["phrase"], " ") if window else query
    return _SKELETON.sub(" ", _INTENT.sub(" ", text))
def global_intent(query): return bool(_INTENT.search(query))
_STOP = frozenset("""how where when what why who which did do does was were have has had are can could
                    would their about tell me his her she he they it my us you your s""".split())
_TEMPORAL = re.compile(
    r"(?<!\d)\d{4}[-/年]\d{1,2}|日期|何时|最早|最晚|先后|随后|之后|上次|下一次|[本上下](?:周|个?月|季度)|前天|近.{1,4}[天周]|\b(?:current|latest|recent|last|before|since|after|past|during|first|next|previous|subsequent|earliest|between|previously|over time)\b",
    re.IGNORECASE)
_MULTI = re.compile(r"\b(?:and then|following|compare|what else|why|how did|and)\b|然后|比较|另外|分别|为什么", re.IGNORECASE)
_ALIAS = {"deployment": "release 部署", "meeting": "会议", "deadline": "due 截止日期", "会议": "meeting", "合同": "contract",
          "发布": "deployment", "截止日期": "deadline", "salary": "compensation", "job": "employment", "birthday": "birth date"}
def _terms(text): return {x for x in _tokens(text) if x not in _STOP}
def _window(query, now):
    if now is None: return None
    invalid_if(now.utcoffset() is None, "calendar queries need a timezone-aware anchor")
    if not (span := parse_relative_time(query, now, use_model=False)): return None
    return {"from_us": span.start_utc_us, "until_us": span.end_utc_us, "anchor": now.isoformat(), "timezone": span.tz_name, "phrase": span.matched_text}
_QUOTED = re.compile(r'"([^"\n]+)"|(?<!\w)\'([^\n]+?)\'(?!\w)|“([^”\n]+)”|‘([^’\n]+)’|「([^」\n]+)」')

def should_early_stop(query, opened, window=None):
    """Fast path before any expansion or second retrieval."""
    if (not opened or window or route_query(query) in {"enumeration", "temporal"} or global_intent(query)
            or (_QUOTED.search(query) and route_query(query) != "exact_code") or _TEMPORAL.search(query) or _MULTI.search(query)):
        return False
    wanted = _terms(query)
    return bool(wanted and wanted <= _terms(opened[0]["text"]))
_GENERIC = frozenset("""i m don t some any good great really more best ways way help tell people something
    find get use make want need recommend recommendations suggest ideas advice would like
    should could think also suitable for with please suggestion this that feel been can
    try different new know better simple easy other about much most kind trying interested""".split())

def _variants(query, probe=()):
    """Prefer missing topic terms over repeated hits. Non-ASCII punctuation does not imply CJK."""
    topic = navigation_topic(query) if global_intent(query) else query
    words = list(dict.fromkeys(t for t in _tokens(topic) if t not in _STOP and t not in _GENERIC))
    cjk = bool(re.search(r"[\u3400-\u9fff]", query))
    if not words or route_query(query) == "exact_code": return []
    if cjk: focus = compact = re.sub(r"请问|麻烦|能不能|是什么|什么时候|有哪些|一下", " ", topic).strip()
    else:
        compact, seen = " ".join(words), [_terms(hit["text"]) for hit in probe]
        priority = sorted(words, key=lambda t: (sum(t in tokens for tokens in seen), -len(t)))
        chosen = set(priority[: min(5, max(2, len(words) // 2))])
        focus = " ".join(w for w in words if w in chosen)
    aliases = [v for k, v in _ALIAS.items() if k in words or (not k.isascii() and k in query)]
    attempts, quotes = [compact, " ".join([focus, *aliases])], list(_QUOTED.finditer(query))
    if len(quotes) > 1:
        # Retrieve shared setup separately and treat all alternatives equally.
        stem, options = query[: quotes[0].start()].strip(), [m.group(m.lastindex) for m in quotes]
        attempts = [stem, " ".join(options), *attempts]
    elif quotes: attempts.insert(0, quotes[0].group(quotes[0].lastindex))
    variants, skip = {}, {(), tuple(_tokens(query))}
    for candidate in attempts:
        if (key := tuple(_tokens(candidate))) not in skip: variants.setdefault(key, candidate)
    return list(variants.values())[:2]

def _merge(channels, limit):
    scores, coords = defaultdict(float), {}
    for i, channel in enumerate(channels):
        for rank, row in enumerate(channel):
            w = row["w"]
            EvidenceChanged.when(w in coords and coords[w]["quote_sha256"] != row["quote_sha256"], "inconsistent index")
            coords[w] = row
            # Keep native hits competitive even when both rewrites miss their terms.
            base = (0.60 if i else 1.25) / (61 + rank)
            scores[w] += base + 0.022 / (1 + rank) if not i and len(channels) > 1 else base
    return [(coords[w], scores[w] * 100) for w in sorted(scores, key=lambda w: (-scores[w], w))[:limit]]

def _context(session, ranked, limit, expanded, calendar, *, probes=None):
    probes, scores = {} if probes is None else probes, {row["w"]: score for row, score in ranked}
    # Retain direct calendar hits outside the fusion cut for byte planning.
    for row in calendar:
        if len(scores) < 2 * limit: scores.setdefault(row["w"], 1.0)
    for rank, (row, score) in enumerate(ranked):
        if len(scores) >= limit * 3: break
        radius = 2 if expanded and rank < 3 else 1
        for wid in neighbors(session, row, probes, radius):
            if len(scores) >= limit * 3: break
            weight = 0.60 if radius == 1 else (0.90 if wid in row["context_ws"] else 0.80)
            scores[wid] = max(scores.get(wid, 0), score * weight)
    return scores

def _original(row):
    return (type(row.get("kind")) is int and row["kind"] == 1 and row.get("derived") is False and live_original(row))

def locate_multi(host, queries, *, limit=40, namespaces=None, known_at=None):
    invalid_if((isinstance(queries, (str, bytes)) or not 1 <= len(queries) <= 3 or not 1 <= limit <= 64), "bounded query list required")
    session = _Session(host, namespaces, known_at)
    return [session.locate(q, limit) for q in queries]
def _focus(query, window): return _terms(navigation_topic(query, window) if global_intent(query) else query) - _GENERIC
_ADVICE = re.compile(r"\b(?:recommend(?:ations?)?|suggest(?:ions?)?|advice|tips|should I|help me choose)\b" r"|推荐|给我.{0,5}建议|帮我选|有什么好办法", re.IGNORECASE)
_RECALL = re.compile(r"\b(?:did|previous(?:ly)?|remind|already|earlier|yesterday|last time)\b|之前|上次|昨天|曾经|还记得", re.IGNORECASE)

def _advice_prior(query, row):
    # Use first-person constraints only. Source role alone cannot establish ownership or authority.
    direct = row.get("actor") in ("owner", "user") and row.get("forward_origin") in (None, "", "unknown")
    return 2.0 if direct and _ADVICE.search(query) and not _RECALL.search(query) else 1.0

def execute_query(host, query, *, now=None, max_bytes=16000, limit=40,
                  max_rounds=3, binding=None, namespaces=None, known_at=None, bounded_originals=False, dialogue=()):
    """A trusted store, domain and grant binding allows one fresh restart on ordinary append only.
    Bounded mode requires pinned grants and clocks and admits whole originals up to 8192 bytes."""
    invalid_if(type(bounded_originals) is not bool, "bounded_originals must be boolean", TypeError)
    invalid_if(isinstance(namespaces, (str, bytes)), "namespace list required", TypeError)
    scope = tuple(namespaces) if namespaces is not None else None
    invalid_if(bounded_originals and binding is not None, "pinned originals cannot restart")
    generation = binding() if binding is not None else None
    EvidenceChanged.when(binding is not None and (type(generation) not in (str, bytes) or not generation), "missing binding identity")
    required = None
    for attempt in range(2):
        try:
            result = _execute_once(host, query, now=now, max_bytes=max_bytes, limit=limit, max_rounds=max_rounds,
                                   namespaces=scope, known_at=known_at, expected=required, bounded_originals=bounded_originals, dialogue=dialogue)
        except _Advance as change:
            if attempt or binding is None or binding()!=generation: raise
            required = change.stamp
            continue
        EvidenceChanged.when(binding is not None and binding()!=generation, "authority changed during read")
        if attempt: result["trace"]["restarts"] = attempt
        return result

def _execute_once(host, query, *, now=None, max_bytes=16000, limit=40, max_rounds=3,
    bounded_originals=False, expected=None, namespaces=None, known_at=None, dialogue=()):
    invalid_if(not (type(max_rounds) is int and 1 <= max_rounds <= 3 and type(limit) is int and 1 <= limit <= 64), "query bounds")
    invalid_if((not isinstance(query, str) or not query.strip() or len(query.encode()) > 4096 or not 1 <= max_bytes <= 65536), "query or byte budget")
    session, anchor = (_BoundedSession if bounded_originals else _Session)(host, namespaces, known_at), _window(query, now)
    session.upgrade_captures, revisions = not bounded_originals, {}
    def locate(text, **filters):
        hits = session.locate(text, limit, **filters)
        for i, hit in enumerate(hits):
            w = hit["w"]
            matched, head = hit.get("matched_w", w), hit.get("head_w", w)
            if matched == head == w: continue
            EvidenceChanged.when(w not in (matched, head) or any(not witness_id(n) for n in (matched, head))
                                 or type(hit.get("head_matched")) is not bool, "invalid revision mapping")
            pair = session.open([matched, head])
            EvidenceChanged.when(len(pair) != 2 or not _original(pair[-1]) or pair[0].get("derived") is not False
                                 or any(r["namespace"] != hit["namespace"] or r["source"] != hit["source"] for r in pair)
                                 or session.opened[w]["quote_sha256"] != hit["quote_sha256"], "unverified revision pair")
            link = dict(matched_w=matched, head_w=head, head_matched=hit["head_matched"], matched_sha256=pair[0]["quote_sha256"], head_sha256=pair[1]["quote_sha256"])
            revisions[matched] = link
            hits[i] = dict(pair[0], **link)
        return hits
    channels = [locate(query)]
    EvidenceChanged.when(expected is not None and session.stamp != expected, "snapshot changed during recovery")
    queries, rounds = [query], [{"op": "locate", "count": len(channels[0])}]
    probe = [r for r in session.open([hit["w"] for hit in channels[0][:2]]) if _original(r)]
    stopped = not revisions and should_early_stop(query, probe, anchor)
    if not stopped and max_rounds > 1:
        variants = _variants(query, probe)
        if anchor:
            channels.append(locate(query, time_from=anchor["from_us"], time_to=anchor["until_us"], strict_time=True))
            queries.append(query)
            rounds.append({"op": "calendar", "count": len(channels[-1])})
        for variant in variants:
            if len(channels) >= max_rounds: break
            if len(variant.encode()) > 4096: continue
            channels.append(locate(variant))
            queries.append(variant)
            rounds.append({"op": "lexical", "count": len(channels[-1])})
    probes, ranked, expanded = {}, _merge(channels, limit), not stopped and max_rounds > 1
    scores = _context(session, ranked, limit, expanded, channels[1] if anchor and expanded else [], probes=probes)
    for w, link in revisions.items():
        if w in scores: scores.setdefault(link["head_w"], scores[w] if link["head_matched"] else 0.0)
    direct, originals = {r["w"] for r in channels[0][:2]}, []
    for row in session.open(list(scores)):
        if row["w"] in probes: verify_turn(probes[row["w"]], row)
        if not _original(row): continue
        relevance = scores[row["w"]]
        if expanded and row["w"] not in direct and row["actor"] == "assistant":
            # Protect the two strongest matches and moderate the byte cost of long adjacent replies.
            relevance /= max(1.0, row["length"] / 1024) ** 0.5
        if expanded: relevance *= _advice_prior(query, row)
        originals.append(dict(row, relevance=relevance, **revisions.get(row["w"], {})))
    EvidenceChanged.when(any(row["quote_sha256"] != session.opened[row["w"]]["quote_sha256"]
                          for row, _ in ranked if row["w"] not in session.excluded), "locate/open mismatch")
    recent_ids = []
    if dialogue and not bounded_originals and not anchor:
        from ._recent import recent
        for row in recent(session, query, dialogue, now):
            recent_ids.append(row["w"])
            if row["w"] not in scores: originals.append(dict(row, relevance=1.0))
    # Freeze before packet planning.
    lexical_ws = [r["w"] for r in originals]
    snapshot = {"cursor": session.stamp[0], "revocation_epoch": session.stamp[1], "searchable_s": session.stamp[2]}
    tz = now.tzinfo if now is not None else UTC
    packet = assemble_evidence_packet(query, originals, max_bytes=max_bytes, now=now, timezone_name=tz,
                                      revocation_epoch=session.stamp[1], explain=True, recent_ids=recent_ids)
    cited = []
    for row in packet["left_witnesses"]:
        stamp = row.get("occurred_from")
        if stamp is not None:
            local = datetime.fromtimestamp(stamp / 1e6, UTC).astimezone(tz)
            if (span := _window(row["text"], local)):
                cited.append(dict(span, w=row["w"], quote_sha256=row["quote_sha256"]))
    if originals:
        delivered = packet["left_witnesses"] or originals
        check = session.opened[delivered[0]["w"]]
        final = session.request("open", witness=check["w"], length=8)
        EvidenceChanged.when(len(final["evidence"]) != 1, "missing final probe")
        verify_turn(final["evidence"][0], check)
    packet["unknown_after_erasure"] = session.unknown_after_erasure
    packet["trace"] = {"revisions": list(revisions.values()), "rounds": rounds, "early_stop": stopped, "input_root": session.stamp[0],
                       "revocation_epoch": session.stamp[1], "calendar_anchor": anchor, "utterance_anchors": cited,
                       "calls": session.calls, "candidate_ws": lexical_ws, "lexical_candidate_ws": lexical_ws.copy(),
        "lexical_round_ws": [[hit["w"] for hit in channel] for channel in channels], "lexical_query_sha256": [sha(q.encode()) for q in queries
                       ], "snapshot": snapshot, "unknown_after_erasure": session.unknown_after_erasure, "conflict": session.conflict}
    packet["trace"]["capture_upgraded"] = session.capture_upgraded
    if bounded_originals or session.excluded: packet["trace"]["excluded"] = session.excluded
    return packet
