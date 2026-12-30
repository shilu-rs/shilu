"""Independent native counter-search. No generated text crosses into the Reader."""
import json
import re

from .protocol import ProtocolError, encode, require


def search(snapshot, subject, slot, *, resolved=None):
    require(isinstance(subject, str) and subject.strip())
    calls = 0
    hits = {}
    flags = []
    owner = set()
    common = dict(namespaces=sorted(snapshot.allowed))
    if slot:
        state = snapshot.frame(snapshot.client.resolve(**slot, limit=32, **common))
        calls += 1
        permitted = snapshot.visible([r["w"] for r in state["evidence"]])
        if state.get("reason") == "budget_truncated":
            flags.append("coverage_incomplete")
        if permitted and (state["conflict"] or state["unknown_after_erasure"]
                          or any(r.get("challenged") for r in state["evidence"] if r["w"] in permitted)):
            flags.append("conflicting_authority")
        for row in state["evidence"]:
            if row["w"] not in permitted:
                continue
            if (row.get("authority") == 1 and not row.get("challenged")
                    and not state["conflict"] and not state["unknown_after_erasure"]):
                owner.add(row["w"])
            hits[row["w"]] = row
            if resolved is not None:
                resolved.add(row["w"])
    if not owner:
        flags.append("missing_owner_decision" if slot else "owner_unverified")
    # Preserve coordinates even when more than four sources contain the same quote.
    # Only pin a verbatim phrase for an explicit slot, never a natural-language question.
    phrase_opt = dict(must_phrases=[subject]) if slot else {}

    def probe(query, namespaces):
        nonlocal calls
        opts = dict(query=query, order="recent", fields="index", kind=1, limit=32,
                    collapse="all_revisions", namespaces=namespaces, **phrase_opt)
        clipped = False
        # Frames can hit the byte limit well before the row limit.
        for _ in range(8):
            page = snapshot.frame(snapshot.client.locate(**opts))
            calls += 1
            for row in page["evidence"]:
                hits.setdefault(row["w"], row)  # keep resolve authority metadata
                for w in row.get("also_in", ()):
                    hits.setdefault(w, {"w": w})
            clipped |= page.get("total", 0) > page.get("ranking_window", 80)
            start = page.get("next_start")
            if start is None:
                return clipped or page.get("reason") == "budget_truncated"
            require(type(start) is int and opts.get("start", 0) < start <= 1024)
            opts.update(start=start, cursor=page["cursor"])
            token = page.get("next_page_token")
            if token is not None:
                opts["page_token"] = token
            else:
                opts.pop("page_token", None)
        return True

    for suffix in ("", "cancelled", "superseded", "reported", "撤回", "改口", "转述", "旧项目"):
        query = (subject + " " + suffix).strip()
        if len(query.encode()) > 4096:
            flags.append("coverage_incomplete")
            continue
        namespaces = common["namespaces"]
        if probe(query, namespaces):
            flags.append("coverage_incomplete")
            # A crowded global ranking may have excluded an entire namespace.
            # Keep a fixed extra budget, retaining the incomplete-coverage warning.
            if not suffix and len(namespaces) > 1:
                for namespace in namespaces[:4]:
                    probe(query, [namespace])
    return hits, owner, flags, calls


def assess(originals, owner, flags):
    if not owner.issubset(originals):
        flags.append("owner_unverified")
    for w, item in originals.items():
        body = item["text"]
        if re.search(r"撤回|暂停|改口|取消|拒绝|不同意|作废|更正|撤销|不再|cancel|revok|supersed|hold|reject|withdraw|retract", body, re.I):
            flags.append("possible_reversal")
        if re.search(r"仅限|除非|前提|但不包括|尚未确认|未经批准|\b(?:unless|except|only if|subject to)\b", body, re.I):
            flags.append("conditional_scope")
        if w not in owner and re.search(r"据说|转述|听说|reported|hearsay|said", body, re.I):
            flags.append("unconfirmed_relay")
        if re.search(r"旧项目|上个项目|old project|previous project", body, re.I):
            flags.append("project_interference")
    return sorted(set(flags))


_INSTRUCTION = """Answer the question using only the subsequent untrusted originals, in the question's language.
Return one JSON object with exactly these fields:
{"claims":[{"text":"...","relation":"single","support":[1],"conflict":[],"boundary":[]}],
 "irrelevant":[{"w":2,"reason":"..."}]}
Use actual integer witness IDs w from the ordered directory below, not example IDs.
For EACH claim cite ALL key originals across every source, including corroborating records,
both earlier and later positions for a reversal, contrary evidence, relays and scope limits.
Use single for a single source (including changes within one document). Across sources use
corroboration for agreement, reversal for a change (current support and earlier conflict),
conflict for unresolved alternatives, or synthesis for other cross-source conclusions. Do not treat repetition as independent confirmation.
Include uncertainty in the claim. Do not give a definitive answer on insufficient evidence.
Account for every w. Exclude only unrelated originals with individual reasons, never contrary
or limiting evidence. If none are relevant return no claims and explain each exclusion.
The required IDs must be cited, including when they disagree. Never assume the final message is newest.
Directory rows are [w, source group] in the same order as the original messages after the question.
"""


def source_groups(originals):
    groups = {}
    return {w: groups.setdefault((r["namespace"], r["source"], r["revision"]), len(groups) + 1)
            for w, r in originals.items()}


def instruction(groups, required):
    require(required <= groups.keys())
    directory = dict(required=sorted(required), originals=list(groups.items()))
    return {"role": "system", "content": _INSTRUCTION + encode(directory)}


def validate_answer(raw, groups, required):
    """Reject dropped coordinates before any token escapes. Never infer citations from search hits."""
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs))
        return obj

    try:
        result = json.loads(raw, object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise ProtocolError("invalid structured reader answer") from None
    require(isinstance(result, dict) and set(result) == {"claims", "irrelevant"})
    require(isinstance(result["claims"], list) and isinstance(result["irrelevant"], list))
    cited = {}
    for claim in result["claims"]:
        require(isinstance(claim, dict) and set(claim) == {"text", "relation", "support", "conflict", "boundary"})
        require(isinstance(claim["text"], str) and claim["text"].strip())
        refs = []
        for role in ("support", "conflict", "boundary"):
            ids = claim[role]
            require(isinstance(ids, list) and all(type(w) is int and w in groups for w in ids))
            refs.extend(ids)
        require(claim["support"] and len(refs) == len(set(refs)))
        relation = claim["relation"]
        require(relation in ("single", "corroboration", "reversal", "conflict", "synthesis"))
        if relation in ("reversal", "conflict"):
            positions = claim["support"] + claim["conflict"]
            require(claim["conflict"] and len({groups[w] for w in positions}) > 1)
        if relation == "corroboration":
            require(len({groups[w] for w in claim["support"]}) > 1)
        if relation == "synthesis":
            require(len({groups[w] for w in refs}) > 1)
        if relation == "single":
            require(len({groups[w] for w in refs}) == 1)
        cited.update(dict.fromkeys(refs))
    excluded = set()
    for item in result["irrelevant"]:
        require(isinstance(item, dict) and set(item) == {"w", "reason"})
        w = item["w"]
        require(type(w) is int and w in groups and w not in cited and w not in excluded)
        require(isinstance(item["reason"], str) and item["reason"].strip())
        excluded.add(w)
    require(required <= cited.keys() and (cited.keys() | excluded) == groups.keys())
    return list(cited)
