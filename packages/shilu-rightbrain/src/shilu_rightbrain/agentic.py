"""Pinned, two-step evidence investigation for a single independent reader."""

from __future__ import annotations

import base64
import re
from datetime import UTC
from hashlib import sha256

from ._agentic_media import Media
from .signals import current_original
from ._investigation import action, preview
from ._query_session import _BoundedSession
from ._turn_window import verify_turn
from ._working_set import Direct, attest_seed, directory, project
from .episode_periods import sanitize_capture_text
from .packetizer import _render
from .query import EvidenceChanged, _original, _Session, execute_query

_CALLS = 128
_DELIVERY = 65536
_MENU = 24576


def _sha(data):
    return sha256(data).hexdigest()


def _same(row):
    return tuple(row.get(k) for k in (
        "namespace", "source", "revision", "domain_id", "w", "total_bytes", "quote_sha256"
    ))


class _Pinned(_Session):
    conflict = False

    def request(self, op, **kwargs):
        if self.calls >= _CALLS:
            raise EvidenceChanged("native call bound exceeded")
        frame = super().request(op, **kwargs)
        for row in frame["evidence"]:
            if (
                type(row.get("revision")) is not int or row["revision"] <= 0
                or row["w"] >= 2**63 or type(row.get("kind")) is not int or row.get("kind") != 1
                or not current_original(row)
                or any(row.get(k, False) is not False for k in (
                    "challenged", "derived", "revoked", "stale", "erased", "superseded", "head_erased", "unknown_after_erasure"
                ))
                or (op == "open" and row.get("derived") is not False)
                or row.get("instruction_authority", "none") != "none"
                or type(row.get("total_bytes")) is not int
                or not 0 < row["total_bytes"] <= 65536
                or not isinstance(row.get("quote_sha256"), str)
                or not re.fullmatch("[0-9a-f]{64}", row["quote_sha256"])
            ):
                raise EvidenceChanged("expected a live original")
        return frame

    def check(self, question):
        if not self.opened:
            self.locate(question, 1)
            return
        w, original = next(iter(self.opened.items()))
        rows = self.request("open", witness=w, length=8)["evidence"]
        if len(rows) != 1 or _same(original) != _same(rows[0]):
            raise EvidenceChanged("changed proof")
        verify_turn(rows[0], original)


class _Scoped(_BoundedSession):
    check = _Pinned.check
    conflict = False


def _seed(host, question, now, grants, known_at):
    result = execute_query(
        host, question, now=now, namespaces=grants, known_at=known_at,
        max_bytes=16000, episode_mode="navigation",
    )
    if result["derived_cards"]:
        raise EvidenceChanged("uncertain first pass")
    tr = result["trace"]
    snap = tr["snapshot"]
    return {
        "text": result["packet"], "images": (), "ids": [r["w"] for r in result["left_witnesses"]],
        "direct": tr["lexical_round_ws"][0], "calls": tr["calls"],
        "conflict": tr["conflict"], "unknown_after_erasure": result["unknown_after_erasure"],
        "snapshot": (snap["cursor"], snap["revocation_epoch"], snap["searchable_s"]),
    }


def _document(doc):
    body = doc["raw"].encode()
    rendered = doc["text"]
    if (
        doc.get("instruction_authority", "none") != "none"
        or not body or doc["offset"] != 0 or len(body) != doc["length"]
        or _sha(body) != doc["quote_sha256"] or _sha(body) != doc["range_sha256"]
        or _sha(rendered.encode()) != doc["rendered_sha256"]
    ):
        raise EvidenceChanged("unverified attachment")
    return rendered


def _proof(row):
    return {k:row[k] for k in (
        "w", "source", "namespace", "revision", "offset", "length",
        "quote_sha256", "range_sha256",
    )}


def _lookup(handles):
    return [int(i[1:]) for i in handles if i.startswith("w")]


class _Investigation:
    def __init__(self, session, question, seed, media, now):
        self.session, self.question, self.seed = session, question, seed
        self.media, self.now = media, now
        self.steps, self.reasons, self.index = [], {}, {}
        self.items, self.picks, self.leads = {}, set(), []
        self.anchors = list(dict.fromkeys(seed.get("ids", [])))
        self.direct = list(dict.fromkeys(seed.get("direct", [])))
        self.docs = seed.get("docs", {})
        self.included = set(seed.get("included_docs", []))
        if not self.included <= self.docs.keys():
            raise EvidenceChanged("unbound attachment")
        for i,d in self.docs.items():
            if not re.fullmatch("d[1-9][0-9]*",i):
                raise EvidenceChanged("invalid document handle")
            self.items[i] = _document(d)
        self.open(self.anchors)
        self.seed_refs = {f"w{i}" for i in self.anchors} | self.included
        self.seed_refs_order = list(dict.fromkeys([*(f"w{w}"for w in self.anchors), *seed.get("included_docs",[])]))
        self.confirmed = []
        self.read_handles = set()
        self.expanded = {}
        self.exposed = {}
        self.partial = set()
        self.windows = {}
        self.probes = {}
        self.open([i for i in seed.get("browse_ids",[]) if i not in self.anchors])
        self.shown = set()
        self.fresh = []
        self.anchor = question
        self.pages = list(seed.get("pages", []))
        self.labels = []
        self.extra_calls = 0

    def open(self, ws):
        refs = []
        for r in self.session.open(ws):
            w = r["w"]
            if w in getattr(self,"probes",{}):
                verify_turn(self.probes[w],r)
            if not _original(r) or (w in self.index and _same(self.index[w]) != _same(r)):
                raise EvidenceChanged("index/open mismatch")
            ref = f"w{w}"
            text = sanitize_capture_text(r["text"])
            if not text.strip():
                self.reasons[ref] = "suppressed"
                continue
            self.items[ref] = _render(r, self.now.tzinfo if self.now else UTC)
            refs.append(ref)
        return refs

    def content(self):
        state = directory(self,_MENU)
        if self.steps and self.steps[-1]["op"]=="page" and "page" in self.steps[-1]:
            # Only the explicitly requested new page. Never replay seed images.
            image=self.media.images[-1]
            if _sha(image) not in {_sha(blob) for blob in self.media.images[:-1]}:
                state.append({"type":"image_url","image_url":{"url":"data:image/png;base64,"+
                             base64.b64encode(image).decode("ascii")}})
        return state

    def move(self, req):
        op = req["op"]
        step = {"op": op}
        if op=="open":
            if set(req["ids"]) & self.partial and "focus" not in req:
                raise ValueError("section focus required")
            if "focus" in req:
                if len(req["ids"]) != 1 or req["ids"][0] not in self.partial:
                    raise ValueError("unissued section")
            self.read_handles.update(req["ids"])
            for i in req["ids"]:
                raw=self.docs[i]["raw"] if i in self.docs else self.session.opened[int(i[1:])]["text"]
                self.expanded[i]=preview(raw,req.get("focus", self.anchor),8192)
            self.picks.update(req["ids"])
            self.fresh = req["ids"]
        elif op=="neighbors":
            w = int(req["id"][1:])
            origin = self.session.opened[w]
            if req.get("end"):
                if not self.tail or not isinstance(self.session,_Scoped):
                    raise ValueError("unsupported ending")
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
            if not self.fresh:
                raise EvidenceChanged("empty preflighted neighborhood")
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
                    if recent.stamp!=self.session.stamp:
                        raise EvidenceChanged("snapshot changed on recent lookup")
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
                if w in self.index and _same(self.index[w])!=_same(r):
                    raise EvidenceChanged("directory drift")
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
            label=self.media.add(req,_DELIVERY-len(self.seed["text"].encode())-512)
            if not label:
                return {"op": op,"diagnostic": "image budget","opened": []}
            if self.media.images[-1] in self.media.images[:-1]:
                self.media.size-=len(self.media.images.pop())
                self.media.info.pop()
                self.media.pages.remove(page)
                return {"op":op,"diagnostic":"duplicate visual","opened":[]}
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
        proof={i:_proof(sess.opened[int(i[1:])]) if i.startswith("w") else {
            k:v for k,v in self.docs[i].items() if k not in ("text","raw")
        }for i in ids}
        visible = {}
        for key,view in self.exposed.items():
            ref=key.split("@")[0]
            if ref in self.docs:
                d=self.docs[ref]
                source={k:v for k,v in d.items() if k not in ("text","raw")}
                original=d["raw"]
            else:
                row=sess.opened[int(ref[1:])]
                source=_proof(row)
                original=row["text"]
            raw=(view if view==original else view.strip("…")).encode()
            offset=original.encode().find(raw)
            visible[key]={"ref":ref,"parent":source,"text_sha256":_sha(view.encode()),
                          "bytes":len(view.encode()),"raw_offset":offset if offset>=0 else None,
                          "raw_length":len(raw) if offset>=0 else None,
                          "raw_sha256":_sha(raw) if offset>=0 else None}
        seed_proofs={i:dict(proof[i],**v) for i,v in self.attested.items() if i in proof}
        for i,v in self.attested.items():
            if i not in seed_proofs:
                parent=(_proof(sess.opened[int(i[1:])]) if i.startswith("w") else
                        {k:x for k,x in self.docs[i].items() if k not in ("text","raw")})
                seed_proofs[i]=dict(parent,**v)
        trace={"early_stop": False,"visible":visible,"first_proof":seed_proofs,"actions": sum((s['op'] not in ('stop','invalid') or bool(self.confirmed) and s['op']=='stop' and len(self.steps)==1)for s in self.steps),
                   "planner_calls": len(self.steps),"steps": self.steps,"stop_reason": reason,
                   "decisions": self.reasons, "discovered":list(self.items),
                   "read":sorted(self.seed_refs | self.picks | self.read_handles),"expansions":{k:len(v.encode()) for k,v in self.expanded.items()},
                   "delivered":ids, "confirmed":list(self.confirmed),"proof": proof,"calls": sess.calls+self.extra_calls,
                   "candidate_ws": list(self.index),"opened_ws": list(sess.opened),"input_root": sess.stamp[0],
                   "revocation_epoch": sess.stamp[1],"searchable_s": sess.stamp[2],
                   "conflict": bool(self.seed.get("conflict") or sess.conflict),
                   "coverage": self.seed.get("coverage",""),"unknown_after_erasure": sess.unknown_after_erasure,
                   "text_bytes": len(text.encode()),"images": self.media.info,"image_bytes": self.media.size,
                   "seed_sha256": _sha(self.seed["text"].encode()),"delivery_sha256": _sha(text.encode())}
        return {"text": text,"images": tuple(self.media.images),"pages": self.pages,
                    "witnesses": _lookup(ids),"trace": trace}


def read_agentic(host,question,*,decide,namespaces,now,initial=None,pdf=None,
                 render=None,page_count=0,known_at=None,binding=None,tail=None,attest=True,finish=None):
    """Use one trusted execute_query seed. A host may supply its attested multimodal seed.

    The read-first callback returns either Direct or one validated read request.
    Supply a grant-generation callback when the host supports dynamic permissions.
    """
    if (not isinstance(question,str) or not question.strip() or len(question.encode())>4096
            or not callable(decide) or isinstance(namespaces,(str,bytes)) or not namespaces):
        raise ValueError("invalid question, planner or grants")
    grants=tuple(namespaces)
    if not grants or any(type(g) is not str or not g for g in grants):
        raise ValueError("explicit namespace grants required")
    generation=binding() if binding else None
    if binding and not generation:
        raise EvidenceChanged("missing grant generation")
    seed=initial if initial is not None else _seed(host,question,now,grants,known_at)
    if not isinstance(seed,dict) or type(seed.get("text")) is not str or len(seed["text"].encode())>16000:
        raise ValueError("invalid seed")
    from ._read_boundary import initial_stamp, scoped
    stamp = initial_stamp(seed, known_at)
    if attest:
        host,seed=scoped(host,question,seed,now,known_at,grants)
    media=Media(pdf,render,page_count,seed["images"])
    session=(_Scoped if seed.get("bounded") else _Pinned)(host,grants,known_at)
    if session.stamp and stamp != session.stamp:
        raise EvidenceChanged("unverified initial head")
    if initial is None:
        session.calls=seed["calls"]
    session.stamp = stamp
    session.unknown_after_erasure |= bool(seed.get("unknown_after_erasure"))
    session.conflict |= bool(seed.get("conflict"))
    run=_Investigation(session,question,seed,media,now)
    run.tail=tail
    run.attested=attest_seed(run) if attest else {}
    def check():
        if binding and binding()!=generation:
            raise EvidenceChanged("permission changed")
        session.check(question)
        if session.calls + run.extra_calls > (256 if seed.get("bounded") else _CALLS):
            raise EvidenceChanged("investigation call cap")
    check()
    reason="step_limit"
    for _ in range(2):
        check()
        payload=run.content()
        check()
        raw=decide("",payload)
        check()
        if isinstance(raw,Direct):
            result=run.deliver("direct" if not run.steps else "after_read")
            return _answered(result, raw.answer, seed, attest)
        try:
            req=action(raw,run.shown,page_count,supplied=run.pages,delivered=run.seed_refs | (run.picks - run.partial))
            if req["op"]=="search" and any(s.get("query")==req["query"].strip() and s.get("order")==req.get("order","relevance") and s.get("like")==req.get("like") for s in run.steps):
                raise ValueError("repeated search")
            if req["op"]=="neighbors" and int(req["id"][1:]) not in run.windows:
                raise ValueError("no verified unread neighbor")
            if req.get("end") and (not tail or not seed.get("bounded")):
                raise ValueError("unsupported ending")
        except (ValueError,RecursionError,UnicodeError):
            run.steps.append({"op":"invalid"})
            reason="invalid_action"
            break
        if req["op"]=="stop":
            run.confirmed=req.get("evidence",[])
            if not run.steps and set(run.confirmed)<=run.seed_refs:
                run.confirmed=[]
            run.picks.update(run.confirmed)
            run.steps.append(req)
            reason="stop"
            break
        run.steps.append(run.move(req))
        check()
    check()
    if finish is not None:
        if reason != "step_limit":
            raise ValueError("invalid native action sequence")
        final = run.content()
        check()
        reply = finish("",final)
        check()
        if not isinstance(reply,Direct):
            raise ValueError("expected terminal answer")
        return _answered(run.deliver(reason),reply.answer,seed,attest)
    return run.deliver(reason)


def _answered(result, answer, seed, attest):
    if not isinstance(answer,str) or not answer.strip():
        raise ValueError("empty answer")
    result["answer"]=answer
    if attest:
        from .read_first import bind_answer
        bind_answer(result,seed)
    return result
