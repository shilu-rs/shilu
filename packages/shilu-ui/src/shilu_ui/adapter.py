"""One request, one bounded grant, no durable session data."""
import hashlib
import hmac
import json
import secrets
import subprocess
import time

KEY = secrets.token_bytes(32)


def require(ok, reason="changed"):
    if not ok:
        raise ValueError(reason)


def positive(n):
    require(type(n) is int and n > 0, "invalid")
    return n


class Projection:
    def __init__(self, args, allow, ns=""):
        require(isinstance(ns,str), "scope")
        self.is_all = not ns
        self.allow = list(dict.fromkeys(ns.split(","))) if ns else allow
        require(all(x in allow for x in self.allow), "scope")
        self.argv = [*args, "--allow", ",".join(self.allow)]

    def cli(self, *args, data=None):
        p = subprocess.run([*self.argv, *args], input=json.dumps(data), text=True,
                           capture_output=True, timeout=30)
        if args == ("verify",):
            return not p.returncode and p.stdout.startswith("PASS ")
        require(not p.returncode or args == ("verify", "--dependencies"), "native")
        return json.loads(p.stdout)

    def read(self, op, **fields):
        return self.cli(op, "--json", "-", data=fields)

    def export(self, op, **fields):
        return self.cli("export", data=dict(op=op, **fields))

    def head(self):
        h = self.export("diagnostics")
        return {k:h[k] for k in ("epoch","seq","root","store_id","allow","searchable_s")}

    def seal(self, *data):
        message = json.dumps([self.allow, *data], sort_keys=True).encode()
        return hmac.digest(KEY, message, "sha256").hex()

    def original(self, w):
        parts = []
        offset = 0
        while True:
            rows = self.read("open", witness=positive(w), offset=offset, length=2048)["evidence"]
            require(rows and rows[0]["w"] == w, "missing")
            row = rows[0]
            parts.append(row["text"])
            offset += row["length"]
            if offset >= row["total_bytes"]:
                break
            require(row["length"])
        text = "".join(parts)
        require(hashlib.sha256(text.encode()).hexdigest() == row["quote_sha256"])
        return dict(row, text=text, offset=0, length=offset)

    def bounded(self, w, offset=0, length=4096):
        require(type(offset) is int and offset >= 0 and type(length) is int and 1 <= length <= 4096, "invalid")
        rows = self.read("open", witness=positive(w), offset=offset, length=length)["evidence"]
        require(rows and rows[0]["w"] == w, "missing")
        row = rows[0]
        if row["offset"] == 0 and row["length"] == row["total_bytes"]:
            require(hashlib.sha256(row["text"].encode()).hexdigest() == row["quote_sha256"])
        return dict(row, truncated=(row["offset"] + row["length"]) < row["total_bytes"],
                    next_offset=row["offset"] + row["length"])

    def open(self, w, before=4, after=4, offset=0, anchor_w=None):
        require(all(type(v) is int and 0 <= v <= 16 for v in (before, after)), "invalid")
        require(type(offset) is int and offset >= 0, "invalid")
        coord, = self.export("visibility", witnesses=[positive(w)])["rows"]
        require(coord["visible"], "unavailable")
        if offset > 0:
            row = self.bounded(w, offset=offset, length=4096)
            return dict(item={**coord, **row, "context": []})
        context = []
        start = 0
        root = None
        center = positive(anchor_w) if anchor_w is not None else w
        while coord["kind"] == 1 and (before or after):
            frame = self.read("open", witness=center, before=before, after=after, limit=32,
                              length=1024, start=start, cursor=root)
            root = frame["cursor"]
            for x in frame["evidence"]:
                require(x["revision"] == coord["r"])
                context.append(x)
            if frame["next_start"] is None:
                break
            start = frame["next_start"]
        row = next((x for x in context if x["w"] == w), None)
        if not row or (row["offset"] == 0 and row["length"] < row["total_bytes"]):
            row = self.bounded(w, offset=0, length=4096)
        else:
            if row["offset"] == 0 and row["length"] == row["total_bytes"]:
                require(hashlib.sha256(row["text"].encode()).hexdigest() == row["quote_sha256"])
            row = dict(row, truncated=(row["offset"] + row["length"]) < row["total_bytes"],
                       next_offset=row["offset"] + row["length"])
        hydrate = [x["w"] for x in context if x["w"] != w and x["observed_us"] == row["observed_us"]
                   and x.get("occurred_from") == row.get("occurred_from")
                   and x["length"] < x["total_bytes"] and x["total_bytes"] <= 4096][:4]
        if hydrate:
            full_map = {x["w"]: self.bounded(x["w"], 0, 4096) for x in [dict(w=hid) for hid in hydrate]}
            context = [full_map.get(x["w"], x) for x in context]
        return dict(item={**coord, **row, "context": sorted(context, key=lambda x: x["w"])})

    def excerpts(self, ids, length=512):
        rows = {}
        while ids:
            batch = self.read("open", witnesses=ids[:32], length=length)["evidence"]
            require(batch and any(x["w"] in ids for x in batch), "unavailable")
            rows.update({x["w"]: x for x in batch})
            ids = [w for w in ids if w not in rows]
        return rows

    def dependencies(self, as_of=None, valid_at=None, after=None, query=""):
        a = self.export("authority", as_of=as_of, valid_at=valid_at)
        events = self.export("erasures", after_epoch=max(0,a["epoch"]-32) if after is None else after)
        actions = {r["a"]:r["value_w"] for r in a["rows"] if not r["erased"]}
        groups = [[actions[i] for i in h["active"] + h.get("challenged", []) if actions.get(i)]
                  for h in a["heads"]]
        excerpts = self.excerpts(list(dict.fromkeys(w for group in groups for w in group)))
        for h, group in zip(a["heads"], groups):
            h["summary"] = " · ".join(self.snippet(excerpts[w], query) for w in group)
        return dict(heads=a["heads"], actions=a["rows"], events=events["rows"])

    def snippet(self, row, query):
        text = row["text"]
        if not query:
            return text
        qlow = query.lower()
        terms = [t for t in qlow.split() if t]
        def _find(buf):
            low = buf.lower()
            p = low.find(qlow)
            return p if p >= 0 else min((i for term in terms if (i := low.find(term)) >= 0), default=-1)
        pos = _find(text)
        if pos < 0 and row["length"] < row["total_bytes"]:
            offset = row["offset"] + row["length"]
            limit = min(row["total_bytes"], 16384)
            while offset < limit:
                part = self.bounded(row["w"], offset, min(4096, limit - offset))
                if not part["length"]:
                    break
                text += part["text"]
                offset += part["length"]
                pos = _find(text)
                if pos >= 0:
                    break
        if pos < 0:
            pos = 0
        start = max(0, pos - 46)
        stop = pos + len(query) + 90
        return ("…" if start else "") + text[start:stop] + ("…" if stop < len(text) else "")

    def timeline(self, query="", time_from=None, time_to=None, as_of=None, valid_at=None,
                 source="", state="", end=None, cursor=None, order=None, humans=False, auto=True):
        a = self.export("authority", as_of=as_of, valid_at=valid_at)
        require(cursor is None or cursor == a["root"])
        query = query.strip()
        order = order or ("relevance" if query else "recent")
        if not query and order == "relevance":
            order = "recent"
        require(order in ("scan","recent","relevance"), "invalid")
        states, incomplete, links, topics = {}, set(), {}, {}
        def identity(x):
            return x["scope"], x["subject"], x["key"]
        for h in a["heads"]:
            if h.get("incomplete"):
                incomplete.add(identity(h))
            for i in h["active"]:
                states[i] = "conflict" if h.get("conflict") else "active"
            for i in h.get("challenged", []):
                states[i] = "challenged"
        for act in a["rows"]:
            w = act["value_w"]
            if act["authority"] and w:
                links.setdefault(w, []).append(act["a"])
                if identity(act) in incomplete:
                    states[act["a"]] = "incomplete"
                else:
                    states.setdefault(act["a"], "retired")
                if not act["erased"] and query and query.lower() in " ".join([act["scope"],act["key"]]).lower():
                    topics[w] = act["scope"] + " / " + act["key"]
        # Real stores (>1k commits) use native per-source outline with server-side recent/scan ordering:
        # 1 locate call per page, distinct emails/docs/threads, no >100k reversal or shard flooding.
        outline = not query and not source and not state and a.get("searchable_s", 0) > 1000
        reverse = not outline and not query and order != "scan"
        opts = dict(query=query, fields="outline" if outline else "index",
                    order=order if (query or outline) else "scan", known_at=as_of,
                    time_from=time_from, time_to=time_to, cursor=a["root"])
        if humans and len(self.allow) > 1:
            non_ai = [n for n in self.allow if not any(k in n.lower() for k in ("ai-conv", "codex", "claude", "gemini"))]
            if non_ai and len(non_ai) < len(self.allow):
                opts["namespaces"] = non_ai
        window_hours = None
        if (auto and self.is_all and not query and end is None and time_from is None and time_to is None
                and a.get("searchable_s", 0) > 100000 and len(self.allow) > 1):
            window_hours = 24
            opts["time_from"] = int((time.time()-86400)*1_000_000)
            first = self.read("locate", limit=12, **opts)
            if first["total"] == 0:
                window_hours = None
                opts["time_from"] = None
                first = self.read("locate", limit=12, **opts)
        elif outline and end is not None:
            first = None
        else:
            first = self.read("locate", limit=12, **opts)
            if (not outline and auto and self.is_all and not query and end is None and time_from is None
                    and time_to is None and first["total"] > 100000):
                window_hours = 24
                opts["time_from"] = int((time.time()-86400)*1_000_000)
                probe = self.read("locate", limit=12, **opts)
                if probe["total"] > 0:
                    first = probe
                else:
                    window_hours = None
                    opts["time_from"] = None
        total = first["total"] if first is not None else 0
        if reverse and total > 100000:
            reverse, order = False, "scan"
        at = (total if reverse else 0) if end is None else positive(end)
        items = []
        seen_docs = {}
        seen_texts = set()
        limited = False
        for turn in range(3 if outline else 6):
            start = max(0, at-12) if reverse else at
            size = at-start if reverse else 12
            frame = self.read("locate", start=start, limit=size, **opts) if (first is None or start or (reverse and size < total)) else first
            if first is None:
                first = frame
                total = frame["total"]
            page = frame["evidence"]
            if reverse:
                while len(page) < size:
                    part = self.read("locate", start=start+len(page), limit=size-len(page), **opts)["evidence"]
                    require(part)
                    page.extend(part)
                at = start
                page.reverse()
            else:
                at = frame["next_start"] or 0
                if at > (100000 if order in ("scan","recent") and outline else 100000 if order=="scan" else 1024) or (not at and start+len(page)<total):
                    limited, at = True, 0
            if outline:
                candidates = {}
                nav_ids = []
                for x in page:
                    nav_w = x["w"] if x.get("kind") == 4 else None
                    if x.get("kind") == 4 and x.get("body_w"):
                        pick = x["body_w"]
                        nav_ids.append(nav_w)
                    elif x.get("last_w") and x.get("first_occurred_us") != x.get("last_occurred_us"):
                        pick = x["last_w"]
                    else:
                        pick = x["w"]
                        if x.get("kind") == 4:
                            nav_ids.append(pick)
                    candidates[pick] = {**x, "w": pick, **({"nav_w": nav_w} if nav_w else {})}
            else:
                candidates = {x["w"]:x for x in page}
                nav_ids = [w for w, x in candidates.items() if x.get("kind") == 4]
            if end is None and not turn:
                candidates.update({w:{} for w in topics if w not in candidates})
            else:
                candidates = {w:x for w,x in candidates.items() if w not in topics}
            ex = self.excerpts(list(candidates)) if candidates else {}
            nav_meta = {}
            for nw in dict.fromkeys(nav_ids):
                try:
                    raw_nav = ex[nw]["text"] if (nw in ex and ex[nw]["length"] == ex[nw]["total_bytes"]) else self.bounded(nw, 0, 2048)["text"]
                    nav_obj = json.loads(raw_nav)
                    anc = nav_obj.get("anchor") if isinstance(nav_obj, dict) else None
                    if isinstance(anc, dict) and anc.get("filename"):
                        nav_meta[nw] = {k: anc.get(k) for k in ("filename", "ext", "coverage_state", "size_bytes") if anc.get(k) is not None}
                except (ValueError, KeyError, TypeError, subprocess.SubprocessError):
                    pass
            for w in candidates:
                if w not in ex:
                    continue
                row = {**candidates[w], **ex[w]}
                nw = row.get("nav_w") or (w if row.get("kind") == 4 else None)
                if nw and nw in nav_meta:
                    row["doc_meta"] = nav_meta[nw]
                when = row.get("occurred_from", row["observed_us"])
                if w in topics and ((opts["time_from"] is not None and when < opts["time_from"]) or
                                    (time_to is not None and when >= time_to)):
                    continue
                ids = links.get(w, [])
                tags = {states[i] for i in ids}
                tag = next((s for s in ("incomplete","conflict","challenged","active","retired") if s in tags),"history")
                if (state and state not in tags) or source.lower() not in row["source"]:
                    continue
                if humans and any(str(row.get(k,"")).lower() in ("agent","assistant","ai","model","bot")
                                  for k in ("speaker","actor")):
                    continue
                norm = (row.get("namespace"), row.get("source"), row["text"].strip()[:240])
                if not query and norm in seen_texts:
                    continue
                sz = row.get("total_bytes") or len(row["text"])
                doc_key = (row.get("namespace"), row["source"], row.get("observed_us"), row.get("occurred_from"), row.get("actor"))
                if not query and not outline and len(row.get("source","")) == 64 and doc_key in seen_docs:
                    prev_idx, prev_sz = seen_docs[doc_key]
                    if sz >= 256 and prev_sz < 256:
                        row["text"] = self.snippet(row, query)
                        items[prev_idx] = dict(row, state=tag, actions=ids, topic=topics.get(w))
                        seen_docs[doc_key] = (prev_idx, sz)
                        seen_texts.add(norm)
                        continue
                    if sz >= 256 or prev_sz >= 256:
                        continue
                seen_texts.add(norm)
                if len(row.get("source","")) == 64 and sz >= 120:
                    seen_docs[doc_key] = (len(items), sz)
                row["text"] = self.snippet(row,query)
                items.append(dict(row, state=tag, actions=ids, topic=topics.get(w)))
            if items or not at:
                break
        for i in range(0,len(items),32):
            chunk = items[i:i+32]
            coords = {r["w"]:r for r in self.export("visibility", witnesses=[x["w"] for x in chunk])["rows"]}
            for x in chunk:
                x.update(coords[x["w"]])
        empty = "visibleEmpty" if first["visible_empty"] else "unchecked" if limited or at else "noMatch"
        return dict(items=items, end=at, cursor=a["root"], total=total, order=order, limited=limited,
                    empty=empty, unknown=first["unknown_after_erasure"], heads=a["heads"],
                    window_hours=window_hours, window_from=opts["time_from"] if window_hours else None)

    def recheck(self, epoch):
        event, = self.export("erasures",after_epoch=positive(epoch)-1,limit=1)["rows"]
        require(event["epoch"]==epoch and self.cli("verify"))
        ids = [e["witness"]["w"] for e in event["effects"]]
        for start in range(0,len(ids),32):
            require(not self.read("open",witnesses=ids[start:start+32])["evidence"])
        return dict(verified=all(e["witness"]["destroyed"] for e in event["effects"]),event=event)

    def check(self, receipt):
        result = self.cli("verify","--dependencies",data=dict(protocol=1,op="check",records=[receipt]))
        return dict(g5=result["result"])

    def audit(self, slot):
        issue = self.cli("verify","--dependencies",data=dict(protocol=1,op="issue",
                         premises=[slot], conclusion="Owner review"))["result"]
        if "receipt_sha256" not in issue:
            return dict(g5=issue)
        return dict(receipt=issue, **self.check(issue))

    def refute(self, slot, valid_at, as_of=None, query=""):
        # Never manufacture a historical cut from a wall clock.
        then = self.read("resolve", **slot, valid_at=valid_at, known_at=as_of) if as_of is not None else None
        require(as_of is None or 0 <= as_of <= self.head()["seq"])
        return dict(candidates=self.read("collect",query=query or slot["key"]),
                    then=then, hindsight=self.read("resolve", **slot, valid_at=valid_at),
                    latest=self.read("resolve", **slot), **self.audit(slot))

    def review(self, w, slot, subject_tag=None):
        require(set(slot) == {"scope","subject","key"} and all(
            isinstance(x,str) and x.strip() for x in slot.values()), "invalid")
        h = self.head()
        candidate = self.original(w)
        require(candidate["kind"] == 1 and not candidate["derived"] and
                candidate.get("actor") != "agent", "invalid")
        frame = self.read("resolve", **slot, limit=32, length=64)
        choices = frame["evidence"]
        require(not frame["unknown_after_erasure"] and
                (choices or frame["reason"] == "no_evidence"), "incomplete")
        a = self.export("authority",scope=slot["scope"],key=slot["key"])
        ids = {v["action"] for v in choices}
        if ids:
            matched = [x for x in a["heads"] if ids.intersection(x["active"]+x.get("challenged",[]))]
            require(len(matched)==1 and (not subject_tag or matched[0]["subject"]==subject_tag)
                     and ids == set(matched[0]["active"]+matched[0]["challenged"]),
                    "incomplete")
        else:
            require(not subject_tag and not any(x.get("incomplete") for x in a["heads"]), "incomplete")
        for v in choices:
            act = next(x for x in a["rows"] if x["a"] == v["action"])
            v.update(text=self.original(v["w"])["text"], effective=act["valid_from"])
        require(h == self.head())
        return dict(candidate=candidate, choices=choices, seal=self.seal(h,slot,w,choices), root=h["root"])

    def confirm(self, w, slot, seal, subject_tag=None):
        review = self.review(w,slot,subject_tag)
        require(hmac.compare_digest(seal,review["seal"]))
        choices = review["choices"]
        keep = next((v for v in choices if v["w"]==w),None)
        others = [v for v in choices if v is not keep]
        steps = [dict(op="RETIRE",target=v["action"]) for v in others]
        if not keep:
            if others:
                steps[-1] = dict(op="SUPERSEDE",target=others[-1]["action"],expected_head_w=others[-1]["w"])
            else:
                steps.append(dict(op="ASSERT"))
        elif keep["challenged"]:
            steps.append(dict(op="REINSTATE",target=keep["action"]))
        h = self.head()
        require(h["root"] == review["root"])
        commits = []
        for step in steps:
            require(self.head() == h)
            action = dict(slot,witness=w,**step)
            commit = self.cli("remember","--json",json.dumps(action))
            commits.append(commit)
            new = self.head()
            require(h["seq"]+1 == commit["committed_s"] == new["seq"])
            h = new
        return dict(commits=commits,resolve=self.read("resolve", **slot),**self.audit(slot))

    def plan(self, w, *expected):
        return self.cli("forget","--witness",str(positive(w)),"--format","json",*expected)

    def preview(self, ids):
        require(isinstance(ids,list) and 0 < len(ids) <= 64 and len(set(ids))==len(ids),"invalid")
        h = self.head()
        rows = self.export("visibility", witnesses=ids)["rows"]
        require(len(rows)==len(ids) and all(r["visible"] for r in rows),"missing")
        require(len({r["u"] for r in rows})==len(ids),"siblings")
        targets = [dict(row, **self.plan(row["w"])) for row in rows]
        require(h == self.head())
        return dict(targets=targets, seal=self.seal(h,targets), root=h["root"],
                    plaintext_unerasable=["host logs","prior backups","external exports"])

    def forget(self, ids, seal):
        snapshot = self.preview(ids)
        require(hmac.compare_digest(seal,snapshot["seal"]))
        root = snapshot["root"]
        receipts = []
        for target in snapshot["targets"]:
            w = target["w"]
            try:
                # Only a verified preceding journal may rebase the next native plan.
                current, = self.preview([w])["targets"]
                require(self.head()["root"] == root)
                require(current == dict(target,plan=current["plan"]) and
                        (receipts or current["plan"] == target["plan"]))
                r = self.plan(w,"--expected",current["plan"])
                receipts.append(dict(r,verified=False))
                events = self.export("erasures",after_epoch=r["epoch"]-1)["rows"]
                event, = events
                require(event["plan"]==r["plan"] and event["journal"]==r["journal"] and
                        r["erased_units"]==target["targets"] and w in r["erased_witness_ids"] and
                        r["retired_action_ids"]==target["retired_action_ids"] and
                        self.export("visibility",witnesses=[w])["rows"][0]["destroyed"] and
                        not self.read("open",witness=w)["evidence"] and self.cli("verify"))
                receipts[-1]["verified"] = True
                root = event["root"]
            except (ValueError, KeyError, IndexError, subprocess.SubprocessError):
                return dict(receipts=receipts,failed=w)
        return dict(receipts=receipts)
