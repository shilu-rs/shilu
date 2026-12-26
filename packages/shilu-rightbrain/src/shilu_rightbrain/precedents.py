"""Read-only precedent search with host grants and a structured, revalidated recommendation exit."""

import re
from dataclasses import dataclass
from itertools import islice
from ._snapshot import DeepSession
from ._query_session import PROOF_FIELDS, EvidenceChanged, _Session
from ._turn_window import neighbors
from ._working_set import _proof
from .privacy import sanitize_evidence
from .read_first import encode, require, sha
from ._validation import invalid_if

NEGATIVE = re.compile(r"淘汰|废弃|证伪|失败|否决|止损|不要|禁止|\b(?:failed|rejected|falsified|ruled out|retired|deprecated|do not)\b",
                      re.I)
STATES = {"reuse", "exclude", "premise_changed", "insufficient_evidence"}

def prose(candidate, item, row):
    """Only compare one explicit premise and its own decision clause."""
    text = row["text"]
    if sanitize_evidence(text) != text or text.lstrip().startswith(("{", "[")):
        return None
    for clause in re.split(r"[。\n]|(?=[①-⑳])", text):
        if not any(t.casefold() in clause.casefold() for t in candidate.mechanism):
            continue
        if item.get("address") and item["address"][1] != "self" and item["address"][1] not in clause:
            continue
        match = re.search(r"(?:当时条件|前提|条件|当时|premise|when)\s*[:：]?\s*([^，,；;]{1,100})[，,；;]\s*"
                          r"((?:决定|采用|否决|停用|放弃|淘汰|选择|chose|rejected|decision)[^，,；;]{1,160})"
                          r"(?:[，,；;]\s*(?:实际结果|结果|实测|outcome|result)\s*[:：]?\s*([^，,；;]{1,120}))?", clause, re.I)
        if not match or not any(t.casefold() in match[2].casefold() for t in candidate.mechanism):
            continue
        if not match[1].strip() or match[1].strip().casefold() == candidate.premise.strip().casefold():
            continue
        link = dict(then=match[1].strip(), decision=match[2].strip(), now=candidate.premise, instruction_authority="none",
                    quote_sha256=row["quote_sha256"])
        if row.get("advisory"):
            link.update(advisory=True, coordinate=row["coordinate"])
        else:
            link.update(w=row["w"])
        if match[3]:
            link["outcome"] = match[3].strip()
        return link
    return None

def advisory_rows(candidate, reader):
    if not reader:
        return []
    rows = []
    for entry in reader(candidate):
        require(entry.get("advisory") is True and entry.get("authority") == "unknown"
                and entry.get("candidate_digest") == candidate.digest and entry.get("retrieval") == "found"
                and re.fullmatch("[0-9a-f]{40}", entry["commit"]) and type(entry["line"]) is int and entry["line"] > 0
                and re.fullmatch("[0-9a-f]{64}", entry["sha256"]), "invalid advisory")
        rows.append(
            dict(
                advisory=True,
                coordinate=f"{entry['commit']}#L{entry['line']}",
                quote_sha256=entry["sha256"],
                text=sanitize_evidence(entry["excerpt"]),
                instruction_authority="none",
                score=1,
            )
        )
        require(len(rows) <= 12, "advisory limit")
    return rows

def disposition(candidate, receipt, requested, link):
    item = receipt["results"][candidate.digest]
    counter = [row["quote_sha256"] for hit in item["evidence"] for row in (hit, *hit.get("context", ()))
               if NEGATIVE.search(row["text"])]
    gaps = set(receipt["coverage"]["gaps"])
    incomplete = (item["retrieval"] != "found" or bool(gaps - {"bounded_index"})
                  or ("bounded_index" in gaps and item["authority"] != "verified_active"))
    if item["authority"] == "challenged" or counter:
        state = "exclude"
    elif incomplete:
        state = "insufficient_evidence"
    elif item["authority"] == "verified_active" and any(
        r.get("w") == proof["w"] for r in item["evidence"] for proof in item["authority_proofs"]
    ):
        state = "reuse"
    else:
        state = "insufficient_evidence"
    if requested is not None:
        require(type(requested) is dict and requested.keys() <= {"state", "addressed", "difference"}
                and requested.get("state") in STATES, "invalid disposition")
        wanted = requested["state"]
        if wanted == "premise_changed":
            require(not incomplete and item["authority"] != "challenged" and link
                    and requested.get("difference") == candidate.premise and candidate.premise.strip()
                    and set(requested.get("addressed", ())) == set(counter) == {link["quote_sha256"]},
                    "unanswered counterevidence")
            state = wanted
        elif wanted in ("exclude", "insufficient_evidence"):
            state = wanted
        else:
            require(wanted == state, "unverified reuse")
    return dict(state=state, counterevidence=list(dict.fromkeys(counter)), authority=item["authority"],
                candidate_digest=candidate.digest, snapshot=item["snapshot"], scope=item["scope"])

_TAG = re.compile(r"这个决定|这个教训|这个坑|拍板|否决|证伪|\b(?:decision|lesson|pitfall|ruled out|falsified)\b", re.I)
_LIMITS = dict(candidates=8, per_view=3, per_term=8, witnesses=96, returned=4, small_bytes=250000)

@dataclass(frozen=True)
class Candidate:
    proposal: str
    mechanism: tuple[str, ...] = ()
    failure: tuple[str, ...] = ()
    premise: str = ""
    terms: tuple[str, ...] = ()

    def views(self):
        require(isinstance(self.proposal, str) and self.proposal.strip(), "missing proposal")
        require(isinstance(self.premise, str) and sanitize_evidence(self.premise) == self.premise
                and len(self.premise.encode()) <= 512, "invalid premise")
        for group in (self.terms, self.mechanism, self.failure):
            require(type(group) is tuple and len(group) <= 3, "bounded view required")
        tokens = re.findall(r"[a-zA-Z0-9_-]{3,}|[一-鿿]{2,8}", self.proposal)
        views = ((self.proposal, *self.terms), self.mechanism or tuple(tokens[:2]), self.failure or ("lesson", "教训"))
        for group in views:
            require(all(isinstance(v, str) and v.strip() and len(v.encode()) <= 512 and sanitize_evidence(v) == v
                    for v in group), "invalid search term")
        return tuple(tuple(dict.fromkeys(v.strip().casefold() for v in group))[:3] for group in views)

    @property
    def digest(self):
        self.views()
        return sha(encode(vars(self)))

def _authority(session, address, workspace):
    if address is None:
        return "unknown", []

    # Resolve may carry an action. Never treat it as an open or weaken _Pinned.
    class Resolution:
        def internal(self, op, **kw):
            frame = session.host.internal(op, **kw)
            # Only a returned challenged bundle permits conflict audit despite the shared denial reason.
            if (frame.get("reason") == "blocked_by_policy_or_conflict" and frame.get("conflict") is True
                    and frame.get("unknown_after_erasure") is False and frame.get("evidence")
                    and (len(frame["evidence"]) > 1 or frame["evidence"][0].get("challenged") is True)):
                return dict(frame, reason=None)
            return frame

    probe = _Session(Resolution(), session.bounds["namespaces"], session.bounds.get("known_at"))
    probe.stamp = session.stamp
    scope, subject, key = address
    session.guard()
    frame = probe.request("resolve", scope=scope, subject=subject, key=key, length=4096)
    EvidenceChanged.when(probe.unknown_after_erasure, "unknown after erasure")
    rows = frame["evidence"]
    if not rows or frame.get("reason") is not None or frame.get("unknown_after_erasure") is not False:
        return "unknown", []
    proofs = []
    for r in rows:
        if not (r.get("kind") == 1 and r.get("derived") is False and type(r.get("challenged")) is bool
                and r.get("instruction_authority") == "explicit"
                and all(type(r.get(k)) is int and r[k] > 0 for k in ("action", "authority"))):
            return "unknown", []
        if not (opened := session.open([r["w"]])):
            return "unknown", []
        original = opened[0]
        if (any(original.get(k) != r.get(k) for k in PROOF_FIELDS) or original.get("scope") != scope
                or original.get("cwd_root") != workspace):
            return "unknown", []
        proofs.append(dict(_proof(original), action=r["action"], challenged=r["challenged"]))
    if any(r["challenged"] for r in rows) or (len(rows) > 1 and frame.get("conflict") is True):
        return "challenged", proofs
    if len(rows) == 1 and frame.get("conflict") is False:
        return "verified_active", proofs
    return "unknown", []

def _eligible(row, scope, workspace):
    return (row.get("scope") in (None, scope) and row.get("cwd_root") == workspace
            and sanitize_evidence(row["text"]) == row["text"])

def _rank(candidate, records, links):
    views, ranked = candidate.views(), []
    for w, record in records.items():
        text = record["text"].casefold()
        matched = [any(t in text for t in group) for group in views]
        if not (matched[0] or matched[1] or (candidate.failure and matched[2])):
            continue
        tagged = bool(_TAG.search(text))
        score = sum(matched) * 2 + tagged
        ranked.append(dict(record, score=score, matched=matched, tagged=tagged,
                      context=[records[i] for i in links.get(w, ()) if i in records]))
    return sorted(ranked, key=lambda x: (-x["score"], -x["w"]))

def _pool(session, generation, terms, gaps, coverage):
    links = {}
    small = session.small(generation, ())
    if small is not None:
        ids = list(small)
        coverage["scan"] = "complete_inventory"
        for i, w in enumerate(ids):
            row = session.opened[w]
            links[w] = [n for n in ids[max(0, i - 1) : i + 2] if n != w and abs(n - w) == 1 and all(
                        session.opened[n].get(k) == row.get(k) for k in ("source", "revision", "namespace", "session_tag",
                        "cwd_root", "scope", "topic_tag"))]
        coverage["searched_terms"] = terms
        return ids, links
    gaps.append("bounded_index")
    coverage["scan"] = "bounded_index"
    hits = {}
    for term in terms:
        coverage["searched_terms"].append(term)
        for hit in session.locate(term, _LIMITS["per_term"]):
            hits.setdefault(hit["w"], hit)
    ids, probes = {}, {}
    for w, hit in hits.items():
        if len(ids) >= _LIMITS["witnesses"]:
            gaps.append("witness_limit")
            break
        ids[w] = None
        links[w] = neighbors(session, hit, probes, 1)
        for n in links[w]:
            if len(ids) < _LIMITS["witnesses"]:
                ids[n] = None
    return [r["w"] for r in session.open(list(ids))], links

def check_precedents(host, candidates, *, namespaces, scope, binding, workspace=None, addresses=None, known_at=None,
                     advisory=None):
    """Search all proposals under one pin. Addresses map candidate digests to trusted (scope,subject,key)."""
    candidates = list(islice(candidates, 9))
    require(0 < len(candidates) <= 8 and not isinstance(namespaces, (str, bytes)), "invalid candidates or grants")
    grants = tuple(namespaces)
    require(grants and all(isinstance(n, str) and n for n in grants) and isinstance(scope, str) and scope,
            "missing scope")
    require(workspace is None or isinstance(workspace, str) and workspace, "invalid workspace")
    generation = binding()

    def guard():
        EvidenceChanged.when(not generation or binding() != generation, "grant changed")

    unique = {c.digest: c for c in candidates}
    views = [c.views() for c in unique.values()]
    terms = list(dict.fromkeys(t for i in range(3) for j in range(3) for v in views for t in v[i][j : j + 1]))
    addresses = addresses or {}
    for digest, address in addresses.items():
        require(digest in unique and type(address) is tuple and len(address) == 3 and address[0] == scope
                and all(type(v) is str and v.strip() for v in address), "invalid authority address")
    gaps = []
    coverage = dict(grants=grants, scope=scope, workspace=workspace, known_at=known_at, limits=dict(_LIMITS),
                    searched_terms=[], gaps=gaps, snapshot=None)
    session = DeepSession(host, grants, known_at, None, guard)
    result = {}
    try:
        session.locate(terms[0], 1)
        coverage["snapshot"] = session.stamp
        ids, links = _pool(session, generation, terms, gaps, coverage)
        records = {}
        for w in ids:
            row = session.opened[w]
            if _eligible(row, scope, workspace):
                records[w] = dict(_proof(row), text=row["text"], instruction_authority="none")
            elif "filtered" not in gaps:
                gaps.append("filtered")
        if session.excluded:
            gaps.append("excluded")
        for digest, candidate in unique.items():
            address = addresses.get(digest)
            authority, proofs = _authority(session, address, workspace)
            if authority == "challenged" and "conflict" not in gaps:
                gaps.append("conflict")
            ranked, notes = _rank(candidate, records, links), advisory_rows(candidate, advisory)
            if address and authority == "unknown" and "unresolved_address" not in gaps:
                gaps.append("unresolved_address")
            if len(ranked) > 4 and "result_limit" not in gaps:
                gaps.append("result_limit")
            result[digest] = dict(candidate_digest=digest, scope=scope, snapshot=session.stamp,
                                  retrieval="found" if ranked or notes else "incomplete" if gaps else "none_found", authority=authority,
                                  address=address, authority_proofs=proofs, evidence=ranked[:4], advisory=notes)
        if session.conflict and "conflict" not in gaps:
            gaps.append("conflict")
        session.revalidate({r["w"]: r for v in result.values() for r in [*v["evidence"], *v["authority_proofs"],
                           *(x for hit in v["evidence"] for x in hit["context"])]})
        session.check(terms[0])
        guard()
    except (EvidenceChanged, PermissionError, OSError, RuntimeError):
        gaps.append("access_snapshot_or_erasure")
        result = {digest: dict(candidate_digest=digest, scope=scope, snapshot=session.stamp, retrieval="blocked",
                  authority="unknown", authority_proofs=[], evidence=[]) for digest in unique}
    for item in result.values():
        item["evidence"].extend(item.pop("advisory", []))
    return dict(coverage=coverage, results=result)

def association(candidate, receipt):
    """Return one bound comparison, never a metric from a neighbouring decision."""
    item = receipt["results"].get(candidate.digest)
    if not item or item["authority"] == "challenged" or not candidate.premise or not candidate.mechanism:
        return None
    for row in item["evidence"]:
        if link := prose(candidate, item, row):
            return link
        if row.get("advisory"):
            continue
        try:
            from ._validation import decode_unique

            event = decode_unique(row["text"])
        except (ValueError, RecursionError):
            continue
        if (not isinstance(event, dict) or not all(type(event.get(k)) is str and event[k].strip() and len(event[k]) <= 180
                for k in ("decision", "premise", "mechanism")) or event["mechanism"] not in candidate.mechanism
                or event.get("proposal") != candidate.proposal or event["premise"] == candidate.premise
                or event.get("scope") != item["scope"] or not item.get("address")
                or event.get("subject") != item["address"][1] or event.get("key") != item["address"][2]):
            continue
        comparison = dict(w=row["w"], quote_sha256=row["quote_sha256"], decision=event["decision"], then=event["premise"],
                          now=candidate.premise, instruction_authority="none")
        if type(event.get("outcome")) is str and 0 < len(event["outcome"]) <= 180:
            comparison["outcome"] = event["outcome"]
        return comparison
    return None

def decide_with_precedents(host, candidates, choose, **options):
    """The model may select proposals, never supply a trusted receipt or extra prose."""
    candidates = tuple(islice(candidates, 9))
    require(all(type(c) is Candidate for c in candidates), "typed proposals required")
    generation = options["binding"]()
    first = check_precedents(host, candidates, **options)
    original = sha(encode(first))
    EvidenceChanged.when(any(v["retrieval"] == "blocked" for v in first["results"].values()), "check blocked")
    selected = choose(first)
    requests = selected if isinstance(selected, dict) else {}
    final = list(selected) if isinstance(selected, dict) else selected
    require(type(final) in (list, tuple) and 0 < len(final) <= 8 and all(type(c) is Candidate for c in final),
            "structured recommendations required")
    invalid_if(any(c.digest not in first["results"] for c in final), "unchecked candidate")
    checked = check_precedents(host, candidates, **options)
    EvidenceChanged.when(generation != options["binding"]() or original != sha(encode(checked)), "recheck required")
    states, comparisons = {}, []
    recommendations = []
    for candidate in final:
        if (link := association(candidate, checked)):
            evidence = checked["results"][candidate.digest]["evidence"]
            comparisons.append((next(r["score"] for r in evidence if r["quote_sha256"] == link["quote_sha256"]), link))
        decision = disposition(candidate, checked, requests.get(candidate), link)
        states[candidate.digest] = decision
        if decision["state"] in ("reuse", "premise_changed"):
            recommendations.append(candidate.proposal)
    context = max(comparisons, key=lambda pair: pair[0])[1] if comparisons else None
    return dict(recommendations=recommendations, dispositions=states, receipt=checked, association=context)
