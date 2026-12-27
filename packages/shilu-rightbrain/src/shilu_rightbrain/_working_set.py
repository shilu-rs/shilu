"""Query-local, permission-checked handles. No generated text enters delivery."""

import json
import re
from collections import Counter
from dataclasses import dataclass
from datetime import UTC
from hashlib import sha256
from ._query_session import EvidenceChanged, _same, _Scoped
from ._turn_window import verify_turn
from .privacy import sanitize_evidence as sanitize_capture_text
from ._validation import invalid_if, decode_unique
from .packetizer import _frame_data, _render
from .query import _GENERIC, _original, _terms, execute_query

_SEARCH_BYTES = 16 * 1024

@dataclass(frozen=True)
class Direct:
    answer: str

def terms(text):
    return _terms(text) - _GENERIC - {"in", "at", "from", "by", "be", "as", "that", "there"}

def preview(text, query, limit=512, *, fallback=None):
    """Use a dense match window, center an isolated hit. Never expose partial UTF-8."""
    invalid_if(type(limit) is not int or limit < 16, "preview limit")
    value = sanitize_capture_text(text)
    raw = value.encode()
    if len(raw) <= limit:
        return value
    words = sorted(terms(query), key=lambda s: (-len(s), s))[:48]
    if fallback and not any(word.casefold() in value.casefold() for word in words):
        return preview(text, fallback, limit)
    width, center = limit - 6, len(raw) // 2
    if words and "\t" in value and "\n" in value:
        # A field from an adjacent row must not boost the wrong record.
        rows = value.splitlines()
        def row_score(row):
            overlap = terms(row) & set(words)
            return sum(min(16,len(t)) for t in overlap)
        best_row = max(rows,key=row_score)
        if row_score(best_row):
            if len(best_row.encode()) > width:
                return preview(best_row, query, limit)
            center = len(value[:value.index(best_row)].encode()) + len(best_row.encode()) // 2
            words = []
    if words:
        pattern, matches = re.compile("|".join(map(re.escape, words)), re.I), []
        offset = prev = 0
        for m in pattern.finditer(value):
            offset += len(value[prev:m.start()].encode())
            prev = m.start()
            matches.append((offset, m[0].casefold(), len(m[0].encode())))
        counts = Counter()
        start = weight = 0
        best = (0, 0)
        for end, word, size in matches:
            if not counts[word]:
                weight += min(len(word), 16)
            counts[word] += 1
            while start < len(matches) and end + size - matches[start][0] > width:
                old = matches[start][1]
                counts[old] -= 1
                if not counts[old]:
                    weight -= min(len(old), 16)
                    del counts[old]
                start += 1
            if (weight, len(counts)) > best and start < len(matches):
                best = (weight, len(counts))
                center = (matches[start][0] + end + size) // 2
    left = min(max(0, center - width // 2), len(raw) - width)
    window = raw[left:left + width].decode(errors="ignore")
    return ("…" if left else "") + window + ("…" if left + width < len(raw) else "")

def action(raw, directory, pages, *, supplied=(), delivered=()):
    invalid_if(type(raw) is not str or len(raw.encode()) > 2048, "action size")
    a = decode_unique(raw)
    invalid_if(type(a) is not dict, "action object")
    op = a.get("op")
    if op == "search" and set(a) <= {"op", "query", "order", "like"}:
        invalid_if("like" in a and not (type(a["like"]) is str and a["like"].startswith("w") and a["like"] in directory), "invalid source")
        q = a.get("query")
        if (type(q) is str and q.strip() and q.isprintable() and len(q.encode()) <= 512
                and sanitize_capture_text(q) == q and a.get("order", "relevance") in ("recent", "relevance")):
            return a
    if op == "neighbors" and set(a) <= {"op", "id", "end"} and "id" in a and type(a.get("end",False)) is bool:
        ref = a["id"]
        if type(ref) is str and ref in directory and ref.startswith("w"):
            return a
    if op == "open" and set(a) <= {"op", "ids", "focus"} and "ids" in a:
        if "focus" in a:
            focus = a["focus"]
            invalid_if(not (isinstance(focus,str) and focus.strip() and focus.isprintable()
                        and len(focus.encode()) <= 512 and sanitize_capture_text(focus) == focus), "invalid section focus")
        refs = a["ids"]
        if (type(refs) is list and 1 <= len(refs) <= 8
                and all(type(i) is str and i in directory and i not in delivered for i in refs)
                and len(set(refs)) == len(refs)):
            return a
    if op == "page" and set(a) == {"op", "page"} and type(a["page"]) is int and 1 <= a["page"] <= pages and a["page"] not in supplied:
        return a
    raise ValueError("unsupported or unavailable action")

def state(run, ref):
    if ref in run.seed_refs:
        return "in_seed"
    return "delivered" if ref in run.picks else "unopened"

def directory(run, bound):
    """Only authorized handle metadata in round one. Later disclose tool deltas."""
    from ._neighbor_check import eligible

    wanted = terms(run.anchor)
    keys = dict.fromkeys([*run.fresh, *(f"w{w}" for w in run.direct),
                          *sorted(run.items, key=lambda i: -len(wanted & terms(run.body(i))))])
    catalog = [{"id": i, "title": sanitize_capture_text(doc.get("origin", i)),
               "type": doc.get("type", "document"), "as_of": doc.get("as_of",doc.get("cutoff"))}
               for i,doc in run.docs.items() if state(run,i)=="unopened"]
    rows = []
    data = {"question": run.question, "step": len(run.steps)+1, "directory": rows,
            "previous": run.steps, "page_count": run.media.count, "pages": run.pages,
            "attachments": catalog, "coverage": run.seed.get("coverage",""),
            "as_of": run.now.isoformat() if run.now else None, "evidence":[]}
    def size(value):
        return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode())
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
    delivered.update(run.fresh)
    run.windows={} if len(run.steps)>=2 else eligible(run.session,candidates[:12],{int(i[1:])for i in delivered if i.startswith("w")},proofs=run.probes)
    data["neighbors"]=[f"w{i}"for i in run.windows]
    if run.session.conflict or run.session.unknown_after_erasure:
        data["disclosure"]={"conflict":run.session.conflict, "unknown_after_erasure":run.session.unknown_after_erasure}
    if run.steps:
        op = run.steps[-1]["op"]
        room, used = _SEARCH_BYTES, size(data)
        for ref in dict.fromkeys(run.fresh):
            if ref in run.seed_refs or (ref in run.exposed and ref not in run.partial):
                continue
            raw = sanitize_capture_text(run.body(ref))
            if not raw.strip():
                continue
            text = run.expanded.get(ref, raw)
            if len(raw.encode()) > (_SEARCH_BYTES if op == "search" else 8192) and op != "open":
                text = preview(raw, run.anchor, 4096, fallback=run.question)
            if (length := len(text.encode())) > room:
                continue
            key = ref if ref not in run.exposed else ref+"@"+str(len(run.steps))
            part = {"id":ref, "text":text}
            if key != ref:
                part["view"]=key
            if ref.startswith("w"):
                row=run.session.opened[int(ref[1:])]
                part.update(actor=row.get("actor"),occurred_us=row.get("occurred_from"))
            # The empty array already pays for both brackets. Charge one comma per later item.
            used += size(part) + bool(data["evidence"])
            if used > bound:
                break
            data["evidence"].append(part)
            room -= length
            run.exposed[key]=text
            if text != raw:
                run.partial.add(ref)
            run.shown.add(ref)
    if run.partial:
        data["sections"]=sorted(run.partial)
    EvidenceChanged.when(size(data) > bound, "directory budget")
    return data

def project(run,limit):
    """Budget by entire originals. Explicit dependencies cannot be silently lost."""
    reasons, picks, labels, base = run.reasons, run.picks, run.labels, run.seed["text"]
    kept, room = set(run.seed_refs), limit-len(base.encode())-sum(len(t.encode())+1 for t in labels)
    reasons.update(dict.fromkeys(kept, "first_pass"))
    # Each search owns an allowance. Give explicit selections and newer hops priority.
    step_for = {}
    for i in reversed(range(len(run.leads))):
        for ref in run.leads[i]:
            step_for.setdefault(ref, i)
    explicit_refs = (i for i in run.items if i in picks)
    spent = [0] * len(run.leads)
    for i in dict.fromkeys([*explicit_refs, *step_for]):
        if i in kept:
            continue
        n, explicit = len(run.items[i].encode())+1, i in picks
        if n>room:
            EvidenceChanged.when(i in run.read_handles and i not in run.partial, "explicit evidence exceeds remaining budget")
            reasons[i]="budget"
            continue
        if not explicit:
            step = step_for[i]
            if spent[step] + n > _SEARCH_BYTES:
                reasons[i] = "lead_limit"
                continue
            spent[step] += n
        reasons[i] = "explicit" if explicit else "search_lead"
        kept.add(i)
        room-=n
    added=[]
    for i,text in run.items.items():
        reasons.setdefault(i,"browse_only")
        if i in kept and i not in run.seed_refs:
            added.append(text)
    for w in run.index:
        reasons.setdefault(f"w{w}","index_only")
    text="\n".join(([base]if base else [])+added+labels)
    EvidenceChanged.when(len(text.encode())>limit, "delivery budget")
    return text,kept

def attest_seed(run):
    """Bind every disclosed first-pass frame to a verified open before inference."""
    raw, results, captions = run.seed["text"], {}, 0
    frames = raw.split("\n") if raw else []
    doclines = {run.items[i]: i for i in run.included}
    for pos,line in enumerate(frames):
        if line in doclines:
            ref=doclines[line]
        elif re.fullmatch(r"physical page [0-9]+|detail [0-9]+ .+",line):
            captions += 1
            continue
        elif line.startswith('data="'):
            try:
                value=json.loads(line[5:])
            except ValueError as exc:
                raise EvidenceChanged("truncated evidence frame") from exc
            match=re.fullmatch(r"\[[^\]\n]+\] w=([1-9][0-9]*) \([^()\n]+\) (?:\[also_in=[^\]\n]+\] )?(.*)",value,re.S)
            EvidenceChanged.when(not match, "unbound origin")
            wid, body = int(match[1]), match[2]
            ref = f"w{wid}"
            EvidenceChanged.when(ref not in run.seed_refs or wid not in run.session.opened, "unverified seed body")
            expected = sanitize_capture_text(run.session.opened[wid]["text"])
            if body != expected and not (len(run.seed_refs) == 1 and body.endswith("…") and len(body) > 1 and expected.startswith(body[:-1])):
                raise EvidenceChanged("unverified seed body")
        else:
            raise EvidenceChanged("unknown seed frame")
        EvidenceChanged.when(ref in results, "duplicate frame")
        results[ref]={"line":pos,"rendered_sha256":_sha(line.encode())}
        if ref.startswith("w"):
            # A clipped or masked seed never attests the entire parent as visible.
            prefix = body if body == expected else body[:-1]
            original = run.session.opened[wid]["text"]
            results[ref]["visible_ranges"] = []
            if prefix and original.startswith(prefix):
                raw = prefix.encode()
                results[ref]["visible_ranges"].append(dict(offset=0, length=len(raw), range_sha256=_sha(raw)))
    EvidenceChanged.when(set(results)!=run.seed_refs or captions != len(run.media.images), "incomplete seed binding")
    return results

_DELIVERY, _MENU = 65536, 24576

PNG = b"\x89PNG\r\n\x1a\n"
MAX_IMAGES = 16
MAX_BYTES = 24 << 20

def _size(png):
    invalid_if(type(png) is not bytes or not png.startswith(PNG) or len(png) <= len(PNG), "expected PNG bytes")
    return len(png)

def _info(png, **fields):
    return dict(fields, bytes=len(png), sha256=_sha(png))

class _Media:
    def __init__(self, pdf, render, page_count, images):
        invalid_if(type(page_count) is not int or not 0 <= page_count <= 1_000_000, "invalid page count")
        if page_count:
            invalid_if(type(pdf) is not bytes or not pdf or not callable(render), "PDF bytes and renderer required")
        elif pdf is not None:
            raise ValueError("page count required")
        invalid_if(type(images) is not tuple or len(images) > MAX_IMAGES, "invalid seed images")
        self.size = sum(map(_size, images))
        invalid_if(self.size > MAX_BYTES, "seed images exceed budget")
        self.pdf, self.render, self.count = pdf, render, page_count
        self.images = list(images)
        self.info = [_info(png, op="initial", image=i) for i, png in enumerate(images, 1)]

    def detail(self, page, box):
        from .region import render_region

        invalid_if(type(page) is not int or not 1 <= page <= self.count or len(self.images) >= MAX_IMAGES, "invalid detail page or image budget")
        invalid_if(not isinstance(box, (list, tuple)) or len(box) != 4 or tuple(box) == (0, 0, 1, 1), "local detail required")
        receipt = {}
        png = render_region(self.pdf, page, box, dpi=300, receipt=receipt)
        invalid_if(self.size + _size(png) > MAX_BYTES, "detail image budget")
        self.size += len(png)
        self.images.append(png)
        self.info.append(_info(png, op="detail", image=len(self.images), **receipt))

    def add(self, page, room):
        number = len(self.images) + 1
        label = _frame_data(f"image {number}: physical page {page}")
        if number > MAX_IMAGES or len(label.encode()) + 1 > room:
            return None, "image budget"
        png = self.render(self.pdf, page, dpi=110)
        if self.size + _size(png) > MAX_BYTES:
            return None, "image budget"
        if png in self.images:
            return None, "duplicate visual"
        self.size += len(png)
        self.images.append(png)
        self.info.append(_info(png, op="page", page=page, dpi=110, image=number))
        return label, None

def _sha(data):
    return sha256(data).hexdigest()

def _document(doc):
    body, rendered = doc["raw"].encode(), doc["text"]
    EvidenceChanged.when((doc.get("instruction_authority", "none") != "none" or not body or doc["offset"] != 0 or len(body) != doc["length"]
                          or not _sha(body) == doc["quote_sha256"] == doc["range_sha256"]
                          or _sha(rendered.encode()) != doc["rendered_sha256"]), "unverified attachment")
    return rendered

def _proof(row):
    return {k:row[k] for k in ("w", "source", "namespace", "revision", "offset", "length", "quote_sha256", "range_sha256")}

class _Investigation:
    def __init__(self, session, question, seed, media, now):
        self.session, self.question, self.seed = session, question, seed
        self.media, self.now = media, now
        self.steps, self.reasons, self.index = [], {}, {}
        self.items, self.picks, self.leads = {}, set(), []
        anchors, self.direct = list(dict.fromkeys(seed.get("ids", []))), list(dict.fromkeys(seed.get("direct", [])))
        self.docs = seed.get("docs", {})
        self.included = set(seed.get("included_docs", []))
        EvidenceChanged.when(not self.included <= self.docs.keys(), "unbound attachment")
        for i,d in self.docs.items():
            EvidenceChanged.when(not re.fullmatch("d[1-9][0-9]*",i), "invalid document handle")
            self.items[i] = _document(d)
        self.probes = {}
        self.open(anchors)
        self.seed_refs = {f"w{i}" for i in anchors} | self.included
        self.read_handles, self.partial = set(), set()
        self.expanded, self.exposed = {}, {}
        self.open([i for i in seed.get("browse_ids",[]) if i not in anchors])
        self.fresh, self.anchor = [], question
        self.pages, self.labels = list(seed.get("pages", [])), []
        self.extra_calls = 0

    def body(self, ref):
        return self.docs[ref]["raw"] if ref in self.docs else self.session.opened[int(ref[1:])]["text"]

    def open(self, ws):
        refs = []
        for r in self.session.open(ws):
            w = r["w"]
            if w in self.probes:
                verify_turn(self.probes[w],r)
            EvidenceChanged.when(not _original(r) or (w in self.index and _same(self.index[w]) != _same(r)), "index/open mismatch")
            ref = f"w{w}"
            text = sanitize_capture_text(r["text"])
            if not text.strip():
                self.reasons[ref] = "suppressed"
                continue
            self.items[ref] = _render(r, self.now.tzinfo if self.now else UTC)
            refs.append(ref)
        return refs

    def content(self):
        # Only a successfully added page has new image data.
        images = (self.media.images[-1],) if self.steps and "page" in self.steps[-1] else ()
        return directory(self, _MENU), images

    def move(self, req):
        op = req["op"]
        step = {"op": op}
        if op=="open":
            invalid_if(set(req["ids"]) & self.partial and "focus" not in req, "section focus required")
            if "focus" in req:
                invalid_if(len(req["ids"]) != 1 or req["ids"][0] not in self.partial, "unissued section")
            self.read_handles.update(req["ids"])
            for i in req["ids"]:
                self.expanded[i] = preview(self.body(i), req.get("focus", self.anchor), 8192)
            self.picks.update(req["ids"])
            self.fresh = req["ids"]
        elif op=="neighbors":
            w = int(req["id"][1:])
            origin = self.session.opened[w]
            if req.get("end"):
                invalid_if(not self.tail or not isinstance(self.session,_Scoped), "unsupported ending")
                window = self.tail(self.session,origin)
                for row in window:
                    if any(row.get(key)!=origin.get(key) for key in ("source","revision","namespace","domain_id","topic_tag","session_tag","meeting_id")):
                        raise EvidenceChanged("foreign ending")
                new=[r["w"] for r in window if f'w{r["w"]}' not in self.seed_refs|self.picks|set(self.exposed)]
                if new:
                    self.fresh = self.open(new)
                    self.picks.update(self.fresh)
                    return {"op": op,"opened": self.fresh,"end": True,"anchor": req["id"]}
            self.fresh=self.open(self.windows[w])
            EvidenceChanged.when(not self.fresh, "empty preflighted neighborhood")
            step["anchor"]=req["id"]
            self.picks.update(self.fresh)
        elif op=="search":
            search = req["query"].strip()
            self.anchor = search
            if isinstance(self.session, _Scoped):
                grants = self.session.bounds["namespaces"]
                if "like" in req:
                    grants = [self.session.opened[int(req["like"][1:])]["namespace"]]
                r = execute_query(self.session.host,search,now=self.now,namespaces=grants,
                                  known_at=self.session.bounds["known_at"],bounded_originals=True)
                self.extra_calls += r["trace"]["calls"]
                self.session.unknown_after_erasure |= r["unknown_after_erasure"]
                self.session.conflict |= r["trace"]["conflict"]
                if tuple(r["trace"]["snapshot"][k] for k in ("cursor","revocation_epoch","searchable_s")) != self.session.stamp:
                    raise EvidenceChanged("unverified follow-up")
                direct = r["trace"]["lexical_round_ws"][0]
                priority = {w:i for i,w in enumerate(direct)}
                hits = sorted(r["left_witnesses"],key=lambda x: priority.get(x["w"],len(priority)))
                if req.get("order")=="recent":
                    recent=_Scoped(self.session.host,grants,self.session.bounds["known_at"])
                    EvidenceChanged.when(recent.stamp!=self.session.stamp, "snapshot changed on recent lookup")
                    hits = recent.locate(search,8,order="recent") + hits
                    self.extra_calls+=recent.calls
                    self.session.unknown_after_erasure |= recent.unknown_after_erasure
                    self.session.conflict |= recent.conflict
            else:
                hits = self.session.locate(search,12,order=req.get("order","relevance"))
                if req.get("order")=="recent":
                    hits += self.session.locate(search,4)
            for r in hits:
                w=r["w"]
                EvidenceChanged.when(w in self.index and _same(self.index[w])!=_same(r), "directory drift")
                self.index[w]=r
            first = list(dict.fromkeys(r["w"]for r in hits))
            prior = {ref for step in self.leads for ref in step}
            first.sort(key=lambda w: f"w{w}" in prior)
            candidates = [i for i in first if f"w{i}" not in self.seed_refs|self.picks|set(self.exposed)][:8]
            self.fresh = self.open(candidates)
            self.leads.append(tuple(self.fresh))
            step.update(query=search,order=req.get("order","relevance"),like=req.get("like"))
        elif op=="page":
            page=req["page"]
            label, diagnostic = self.media.add(page, _DELIVERY - len(self.seed["text"].encode()) - 512)
            if diagnostic:
                return {"op": op, "diagnostic": diagnostic, "opened": []}
            self.pages.append(page)
            self.labels.append(label)
            self.fresh=[]
            step["page"]=page
        step["opened"]=self.fresh
        return step

    def deliver(self,reason):
        text,kept=project(self,_DELIVERY)
        sess=self.session
        ids=[i for i in self.items if i in kept]
        def parent(ref):
            if ref in self.docs:
                return {k: v for k, v in self.docs[ref].items() if k not in ("text", "raw")}
            return _proof(sess.opened[int(ref[1:])])

        proof = {i: parent(i) for i in ids}
        visible = {}
        for key, view in self.exposed.items():
            ref = key.split("@")[0]
            source, original = parent(ref), self.body(ref)
            raw=(view if view==original else view.strip("…")).encode()
            offset=original.encode().find(raw)
            visible[key]={"ref":ref,"parent":source,"text_sha256":_sha(view.encode()),
                          "bytes":len(view.encode()),"raw_offset":offset if offset>=0 else None,
                          "raw_length":len(raw) if offset>=0 else None, "raw_sha256":_sha(raw) if offset>=0 else None}
        seed_proofs = {i: dict(parent(i), **v) for i, v in self.attested.items()}
        trace={"early_stop": False,"visible":visible,"first_proof":seed_proofs,"actions":len(self.steps),
                   "planner_calls": len(self.steps),"steps": self.steps,"stop_reason": reason,
                   "decisions": self.reasons, "discovered":list(self.items),
                   "read":sorted(self.seed_refs | self.picks | self.read_handles),"expansions":{k:len(v.encode()) for k,v in self.expanded.items()},
                   "delivered":ids, "confirmed":[],"proof": proof,"calls": sess.calls+self.extra_calls,
                   "candidate_ws": list(self.index),"opened_ws": list(sess.opened),"input_root": sess.stamp[0],
                   "revocation_epoch": sess.stamp[1],"searchable_s": sess.stamp[2],
                   "conflict": bool(self.seed.get("conflict") or sess.conflict),
                   "coverage": self.seed.get("coverage",""),"unknown_after_erasure": sess.unknown_after_erasure,
                   "text_bytes": len(text.encode()),"images": self.media.info,"image_bytes": self.media.size,
                   "seed_sha256": _sha(self.seed["text"].encode()),"delivery_sha256": _sha(text.encode())}
        return {"text": text,"images": tuple(self.media.images),"pages": self.pages,
                    "witnesses": [int(ref[1:]) for ref in ids if ref.startswith("w")],"trace": trace}
