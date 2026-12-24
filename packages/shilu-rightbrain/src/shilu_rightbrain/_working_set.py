"""Query-local, permission-checked handles. No generated text enters delivery."""

import json
from dataclasses import dataclass

from ._investigation import preview, terms
from ._query_session import EvidenceChanged
from .episode_periods import sanitize_capture_text


_SEARCH_BYTES = 16 * 1024


@dataclass(frozen=True)
class Direct:
    answer: str


def state(run, ref):
    if ref in run.seed_refs:
        return "in_seed"
    return "delivered" if ref in run.picks else "unopened"


def directory(run, bound):
    """Only authorized handle metadata in round one. Later disclose tool deltas."""
    from ._neighbor_check import eligible

    def body(i):
        if i in run.docs:
            return run.docs[i]["raw"]
        return run.session.opened[int(i[1:])]["text"]

    wanted = terms(run.anchor)
    keys = dict.fromkeys([*run.fresh, *(f"w{w}" for w in run.direct),
                          *sorted(run.items, key=lambda i: -len(wanted & terms(body(i))))])
    catalog = [
        {"id": i, "title": sanitize_capture_text(doc.get("origin", i)),
         "type": doc.get("type", "document"), "as_of": doc.get("as_of",doc.get("cutoff"))}
        for i,doc in run.docs.items() if state(run,i)=="unopened"
    ]
    rows = []
    data = {"question": run.question, "step": len(run.steps)+1, "directory": rows,
            "previous": run.steps, "page_count": run.media.count, "pages": run.pages,
            "attachments": catalog, "coverage": run.seed.get("coverage",""),
            "as_of": run.now.isoformat() if run.now else None, "evidence":[]}
    def encode():
        return json.dumps(data,ensure_ascii=False,separators=(",",":"))
    for i in keys:
        if i not in run.items or len(rows)>=18:
            continue
        item={"id": i,"status": state(run,i)}
        if i.startswith("w"):
            r=run.session.opened[int(i[1:])]
            item.update(occurred_us=r.get("occurred_from"),source=r["namespace"])
        rows.append(item)
    handles={r["id"] for r in rows}|{d["id"] for d in catalog}
    run.shown=handles | run.partial
    candidates=[int(r["id"][1:])for r in rows if r["id"].startswith("w")]
    delivered=run.seed_refs | run.picks | set(run.exposed)
    if run.steps:
        delivered=delivered|set(run.fresh)
    run.windows={} if len(run.steps)>=2 else eligible(run.session,candidates[:12],{int(i[1:])for i in delivered if i.startswith("w")},proofs=run.probes)
    data["neighbors"]=[f"w{i}"for i in run.windows]
    if run.session.conflict or run.session.unknown_after_erasure:
        data["disclosure"]={"conflict":run.session.conflict,
                            "unknown_after_erasure":run.session.unknown_after_erasure}
    if run.steps:
        op = run.steps[-1]["op"]
        room = _SEARCH_BYTES if op == "search" else 16384
        for ref in dict.fromkeys(run.fresh):
            if ref in run.seed_refs or (ref in run.exposed and ref not in run.partial):
                continue
            raw = sanitize_capture_text(body(ref))
            if not raw.strip():
                continue
            text = run.expanded.get(ref, raw)
            if len(raw.encode()) > (_SEARCH_BYTES if op == "search" else 8192) and op != "open":
                text = preview(raw, run.anchor, 4096, fallback=run.question)
            if len(text.encode()) > room:
                continue
            key = ref if ref not in run.exposed else ref+"@"+str(len(run.steps))
            part = {"id":ref, "text":text}
            if key != ref:
                part["view"]=key
            if ref.startswith("w"):
                row=run.session.opened[int(ref[1:])]
                part.update(actor=row.get("actor"),occurred_us=row.get("occurred_from"))
            data["evidence"].append(part)
            if len(encode().encode())>bound:
                data["evidence"].pop()
                break
            room -= len(text.encode())
            run.exposed[key]=text
            if text != raw:
                run.partial.add(ref)
            run.shown.add(ref)
    if run.partial:
        data["sections"]=sorted(run.partial)
    text=encode()
    if len(text.encode())>bound:
        raise EvidenceChanged("directory budget")
    return [{"type":"text","text":text}]


def project(run,limit):
    """Budget by entire originals. Explicit dependencies cannot be silently lost."""
    reasons=run.reasons
    confirmed=run.confirmed
    picks=run.picks | set(confirmed)
    labels=run.labels
    base=run.seed["text"]
    # An unchanged seed (including image labels) survives a no-op bit for bit.
    anchor_only=bool(confirmed) and not run.media.images and all(i in run.items for i in run.seed_refs)
    extra=[*confirmed, *(i for i in run.items if i in picks)]
    if anchor_only:
        base=""
        extra.extend(i for i in run.seed_refs_order if i in run.included)
        extra.extend(f"w{w}" for w in run.direct if f"w{w}" in run.seed_refs)
    kept=set() if anchor_only else set(run.seed_refs)
    room=limit-len(base.encode())-sum(len(t.encode())+1 for t in labels)
    for i in kept:
        reasons[i]="first_pass"
    budget=0
    # Reserve explicit evidence before automatic leads. Each search owns
    # its own allowance. Under global pressure prefer the most recent hop.
    step_for = {}
    if not confirmed:
        for index, batch in reversed(list(enumerate(run.leads))):
            for ref in batch:
                step_for.setdefault(ref, index)
    spent = [0] * len(run.leads)
    for i in dict.fromkeys([*extra, *step_for]):
        if i in kept:
            continue
        n=len(run.items[i].encode())+1
        explicit=i in picks
        if i in run.seed_refs and not explicit and budget+n>6000:
            reasons[i]="anchor_limit"
            continue
        if n>room:
            if i in confirmed or (i in run.read_handles and i not in run.partial):
                raise EvidenceChanged("explicit evidence exceeds remaining budget")
            reasons[i]="budget"
            continue
        if not explicit and i not in run.seed_refs:
            step = step_for[i]
            if spent[step] + n > _SEARCH_BYTES:
                reasons[i] = "lead_limit"
                continue
            spent[step] += n
        elif not explicit:
            budget += n
        reasons[i]="explicit" if explicit else "first_pass" if i in run.seed_refs else "search_lead"
        kept.add(i)
        room-=n
    added=[]
    for i,text in run.items.items():
        reasons.setdefault(i,"browse_only")
        if i in kept and (anchor_only or i not in run.seed_refs):
            added.append(text)
    for w in run.index:
        reasons.setdefault(f"w{w}","index_only")
    text="\n".join(([base]if base else [])+added+labels)
    if len(text.encode())>limit or not set(confirmed)<=kept:
        raise EvidenceChanged("delivery budget")
    return text,kept


def attest_seed(run):
    """Bind every disclosed first-pass frame to a verified open before inference."""
    import re
    from hashlib import sha256
    raw=run.seed["text"]
    frames=raw.split("\n") if raw else []
    results={}
    doclines={run.items[i]:i for i in run.included}
    captions=[]
    for pos,line in enumerate(frames):
        if line in doclines:
            ref=doclines[line]
        elif re.fullmatch(r"physical page [0-9]+|detail [0-9]+ .+",line):
            captions.append(line)
            continue
        elif line.startswith('data="'):
            try:
                value=json.loads(line[5:])
            except ValueError as exc:
                raise EvidenceChanged("truncated evidence frame") from exc
            match=re.fullmatch(r"\[[^\]\n]+\] w=([1-9][0-9]*) \([^()\n]+\) (?:\[also_in=[^\]\n]+\] )?(.*)",value,re.S)
            if not match:
                raise EvidenceChanged("unbound origin")
            wid=int(match[1])
            ref=f"w{wid}"
            if ref not in run.seed_refs or match[2]!=sanitize_capture_text(run.session.opened[wid]["text"]):
                raise EvidenceChanged("unverified seed body")
        else:
            raise EvidenceChanged("unknown seed frame")
        if ref in results:
            raise EvidenceChanged("duplicate frame")
        results[ref]={"line":pos,"rendered_sha256":sha256(line.encode()).hexdigest()}
    if set(results)!=run.seed_refs or len(captions)!=len(run.media.images):
        raise EvidenceChanged("incomplete seed binding")
    return results
