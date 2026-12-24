"""Attested, two-hop read-first SDK. A caller supplies only the model transport."""

import base64
import json

from ._query_session import _CALLS, EvidenceChanged, _Pinned, _Scoped
from ._read_boundary import initial_stamp, scoped
from ._working_set import Direct, _Investigation, _Media, _sha as sha, action, attest_seed
from .memo import _unique_object


def encode(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def image_parts(images):
    return [{"type": "image_url", "image_url": {"url": "data:image/png;base64," + base64.b64encode(i).decode("ascii")}}
            for i in images]


def packet_hash(text, images):
    return sha(encode([{"type": "text", "text": text}, *image_parts(images)]) if images else text.encode())


def _tool(name, description, fields, required):
    schema = {"type": "object", "properties": fields, "required": required, "additionalProperties": False}
    return {"type": "function", "function": {"name": name, "description": description, "parameters": schema}}


def tools(state, bounded):
    titles = {
        v["id"]
        for v in state["attachments"]
        if v["id"].startswith("d") and (v.get("title") or "").strip() and v["title"].strip() != v["id"]
    }
    sections = state.get("sections", [])
    unopened = sorted(titles | set(sections))
    witnesses = list(dict.fromkeys(r["id"] for r in state["directory"] if r["id"].startswith("w")))
    hint = (
        "When sufficient, answer in plain text now. If a specific fact is missing, "
        "call one tool silently, without any progress text, answer or preamble. Use only shown handles. "
        "Respect the original task's ordering and update rules. "
    )
    terms = {
        "query": {"type": "string", "maxLength": 512},
        "order": {"type": "string", "enum": ["relevance", "recent"]},
    }
    if bounded and witnesses:
        terms["like"] = {
            "type": "string", "enum": witnesses,
            "description": "Restrict search to this handle's source namespace.",
        }
    result = [_tool("search", hint + "Read matching originals directly. Search again only for a different missing fact.",
                    terms, ["query"])]
    if unopened:
        fields = {"ids": {"type": "array", "minItems": 1, "maxItems": 8,
                          "items": {"type": "string", "enum": unopened}}}
        if sections:
            fields["focus"] = {
                "type": "string", "description": "Required for a long result. Give one ID and the section terms.",
            }
        result.append(_tool("open", "Read a titled attachment, or focus on a specific section of a long result.",
                            fields, ["ids"]))
    if state["neighbors"]:
        fields = {"id": {"type": "string", "enum": state["neighbors"]}}
        if bounded:
            fields["end"] = {"type": "boolean", "description": "Inspect the end of the same source."}
        result.append(_tool("neighbors", "Read adjacent same-source originals.", fields, ["id"]))
    remaining = [i for i in range(1, state["page_count"] + 1) if i not in state["pages"]]
    if remaining:
        result.append(_tool("page", "Request an unseen physical page.",
                            {"page": {"type": "integer", "enum": remaining}}, ["page"]))
    return result


class ReadFirst:
    def __init__(self, reader, seed):
        self.reader = reader
        self.seed = seed
        self.previous = self.prefix = None
        self.stripped, self.images, self.requests = [], [], []
        self.visible = {}

    def prepare(self, state, new_images=()):
        text = state["question"]
        require(text == self.reader[1], "task changed")
        rows = state["directory"]
        fields = {"id", "status", "actor", "occurred_us", "source"}
        require(all(r.keys() <= fields for r in rows), "directory content")
        fields = {"id", "title", "type", "as_of", "status"}
        require(all(r.keys() <= fields and r.get("status", "unopened") == "unopened"
                    for r in state["attachments"]), "attachment content")
        if state["step"] == 1:
            require(not state["evidence"] and not new_images, "initial evidence outside seed")
            meta = {k: state[k] for k in ("attachments", "pages", "page_count", "as_of", "coverage")}
            meta["handles"] = [[r["id"], r["status"], r.get("source", "")] for r in rows]
            if state.get("disclosure"):
                meta["disclosure"] = state["disclosure"]
            meta["neighbors"] = state["neighbors"]
            if "boundary" in state:
                meta["boundary"] = state["boundary"]
            prompt = [{"type": "text", "text": text}]
            if self.seed.text:
                prompt.extend([{"type": "text", "text": self.seed.text}])
            prompt.append({"type": "text", "text": encode(meta).decode()})
            self.prefix = [{"role": "system", "content": self.reader[0]}, {"role": "user", "content": prompt}]
            return (
                self.prefix
                if not self.seed.images
                else [
                    self.prefix[0], {"role": "user", "content": prompt + image_parts(self.seed.images)},
                ]
            )
        require(self.previous is not None and self.prefix is not None, "missing tool request")
        for v in state["evidence"]:
            key = v.get("view", v["id"])
            require(key not in self.visible, "duplicate exposure")
            self.visible[key] = sha(v["text"].encode())
        tool_result = {k: state[k] for k in ("evidence", "neighbors", "pages")}
        for field in ("sections", "disclosure"):
            if field in state:
                tool_result[field] = state[field]
        msg = [
            *self.prefix, {"role": "assistant", "content": None, "tool_calls": [self.previous]},
            {
                "role": "tool", "tool_call_id": self.previous["id"], "content": encode(tool_result).decode(),
            },
        ]
        if new_images:
            msg.append({"role": "user", "content": image_parts(new_images)})
        self.prefix = [
            dict(m, content=[v for v in m["content"] if v["type"] == "text"])
            if isinstance(m["content"], list)
            else m
            for m in msg
            if not (
                m["role"] == "user" and all(v["type"] != "text" for v in m["content"])
            )
        ]
        return msg

    def accept(self, result, state, offered):
        tool = result.get("tool_call")
        answer = result.get("answer")
        if tool is None:
            require(isinstance(answer, str) and answer.strip(), "empty read")
            require(not answer.strip().startswith(("{", "```json")), "text is not a native action")
            return Direct(answer)
        require(
            tool.get("type") == "function" and isinstance(tool.get("id"), str)
            and tool["id"], "invalid native call",
        )
        fn = tool["function"]
        spec = next((t["function"]["parameters"] for t in offered if t["function"]["name"] == fn["name"]), None)
        require(spec is not None, "unissued function")
        args = json.loads(fn["arguments"], object_pairs_hook=_unique_object)
        require(
            type(args) is dict
            and set(spec["required"]) <= args.keys() <= spec["properties"].keys(), "bad arguments",
        )
        for key, value in args.items():
            prop = spec["properties"][key]
            if "enum" in prop:
                require(value in prop["enum"] and type(value) is type(prop["enum"][0]), "unissued handle")
            if key == "ids":
                require(
                    type(value) is list and 1 <= len(value) <= 8 and all(i in prop["items"]["enum"] for i in value)
                    and len(set(value)) == len(value), "unissued id",
                )
        native = json.dumps(dict(op=fn["name"], **args), ensure_ascii=False)
        if fn["name"] == "open":
            sections = set(state.get("sections", []))
            if sections.intersection(args["ids"]) or "focus" in args:
                require(
                    len(args["ids"]) == 1 and args["ids"][0] in sections and "focus" in args, "invalid section",
                )

        handles = {v["id"] for v in state["directory"] + state["attachments"]} | set(state.get("sections", []))
        action(native, handles, state["page_count"], supplied=state["pages"])
        # Discard all co-emitted prose, including possible draft text.
        # Only the native call can enter the dialogue prefix.
        if answer:
            raw = answer.encode("utf-8")
            require(len(raw) <= 512, "mixed answer and action")
            self.stripped.append({"content_sha256": sha(raw), "content_bytes": len(raw)})
        elif result.get("discarded"):
            info = result["discarded"]
            require(
                set(info) == {"content_sha256", "content_bytes"} and type(info["content_bytes"]) is int
                and 0 < info["content_bytes"] <= 512
                and len(info["content_sha256"]) == 64, "mixed answer and action",
            )
            self.stripped.append(info)
        self.previous = {
            "id": tool["id"], "type": "function", "function": {"name": fn["name"], "arguments": fn["arguments"]},
        }
        return native


def bind_answer(result, seed, protocol=None):
    """Bind answer-visible material separately from the projected export packet."""
    trace = result["trace"]
    require(initial_stamp(seed, None) == (trace["input_root"], trace["revocation_epoch"], trace["searchable_s"]),
            "answer snapshot changed")
    answer = result["answer"]
    views = trace["visible"]
    require(
        set(trace["first_proof"])
        == set(seed.get("included_docs", [])) | {f"w{i}" for i in seed.get("ids", [])}, "missing seed receipt",
    )
    ids = [sha(i) for i in result["images"]]
    if protocol:
        require(protocol.visible == {i: v["text_sha256"] for i, v in views.items()}, "unbound tool view")
        require(protocol.images == ids, "image visibility mismatch")
    requests = protocol.requests if protocol else []
    trace["requests"] = requests
    trace["progress_stripped"] = protocol.stripped if protocol else []
    slices = {i: v["bytes"] for i, v in views.items()}
    size = len(seed["text"].encode())
    trace["answer_view"] = {
        "phase": "read" + str(len(requests)) if requests else "callback",
        "request": requests[-1] if requests else None, "images": protocol.last_images if protocol else [],
        "sent_images": ids if protocol else [], "prefix_sha256": trace["seed_sha256"], "prefix_bytes": size,
        "slices": slices, "full_refs": list(trace["first_proof"]), "evidence_bytes": size + sum(slices.values()),
    }
    require(sha(result["text"].encode()) == trace["delivery_sha256"], "delivery changed")

    proofs = trace["proof"]
    for ref, p in proofs.items():
        require(
            p["length"] > 0 and p["offset"] >= 0 and len(p["quote_sha256"]) == 64
            and p["range_sha256"] == p["quote_sha256"] and (p.get("source") or p.get("origin"))
            and trace["decisions"][ref] in ("first_pass", "explicit", "search_lead"), "unbound read",
        )
    require([x["sha256"] for x in trace["images"]] == ids, "image drift")
    receipt = {
        "root": trace["input_root"], "epoch": trace["revocation_epoch"], "seq": trace["searchable_s"],
        "coverage": trace["coverage"], "conflict": trace["conflict"],
        "unknown_after_erasure": trace["unknown_after_erasure"], "originals": proofs,
        "tool_views": trace["visible"], "answer_view": trace["answer_view"],
        "discarded": trace["progress_stripped"], "first_pass": trace["first_proof"],
        "seed_text_sha256": trace["seed_sha256"], "requests": trace["requests"], "images": trace["images"],
        "answer_sha256": sha(answer.encode()), "packet": packet_hash(result["text"], result["images"]),
    }
    if "boundary" in trace:
        receipt["boundary"] = trace["boundary"]
    result["binding"] = dict(receipt, binding=sha(encode(receipt)))


def read_full(host, *, reader, seed, call, **options):
    """call(phase, messages, options, images) returns text or a native tool call."""
    from types import SimpleNamespace


    require(options.pop("attest", True) is True, "attestation required")

    host, seed = scoped(host, reader[1], seed, options.get("now"), options.get("known_at"), options["namespaces"])
    protocol = ReadFirst(reader, SimpleNamespace(text=seed["text"], images=seed["images"]))

    def decide(state, images):
        step = state["step"]
        if "boundary" in seed:
            state["boundary"] = seed["boundary"]
        if step == 1:
            images = seed["images"]
        else:
            require(not set(protocol.images).intersection(map(sha, images)), "duplicate page")
        messages = protocol.prepare(state, images if step > 1 else ())
        offered = tools(state, bool(seed.get("bounded"))) if step < 3 else []
        settings = {"tool_choice": "none"}
        if offered:
            settings.update(tools=offered, tool_choice="auto", parallel_tool_calls=False)
        digest = sha(encode([messages, settings]))
        record = call(f"read{step}", messages, settings, images)
        require(sha(encode([messages, settings])) == digest, "request changed")
        protocol.requests.append(record.get("request", digest))
        protocol.last_images = list(map(sha, images))
        protocol.images.extend(protocol.last_images)
        return protocol.accept(record, state, offered)

    return _read(host, reader[1], seed, decide, protocol=protocol, **options)


def _read(host, question, seed, decide, *, namespaces, now, pdf=None, render=None, page_count=0,
          known_at=None, binding=None, tail=None, protocol=None):
    """Two optional tool calls, then a terminal answer, all under one verified snapshot."""
    if (not isinstance(question, str) or not question.strip() or len(question.encode()) > 4096
            or isinstance(namespaces, (str, bytes)) or not namespaces):
        raise ValueError("invalid question or grants")
    grants = tuple(namespaces)
    require(grants and all(type(g) is str and g for g in grants), "explicit namespace grants required")
    generation = binding() if binding else None
    if binding and not generation:
        raise EvidenceChanged("missing grant generation")
    require(type(seed.get("text")) is str and len(seed["text"].encode()) <= 16000, "invalid seed")
    stamp = initial_stamp(seed, known_at)
    media = _Media(pdf, render, page_count, seed["images"])
    session = (_Scoped if seed.get("bounded") else _Pinned)(host, grants, known_at)
    if session.stamp and stamp != session.stamp:
        raise EvidenceChanged("unverified initial head")
    session.stamp = stamp
    session.unknown_after_erasure |= bool(seed.get("unknown_after_erasure"))
    session.conflict |= bool(seed.get("conflict"))
    run = _Investigation(session, question, seed, media, now)
    run.tail = tail
    run.attested = attest_seed(run)

    def check():
        if binding and binding() != generation:
            raise EvidenceChanged("permission changed")
        session.check(question)
        if session.calls + run.extra_calls > (256 if seed.get("bounded") else _CALLS):
            raise EvidenceChanged("investigation call cap")

    check()
    for step in range(3):
        check()
        payload = run.content()
        check()
        raw = decide(*payload)
        check()
        if isinstance(raw, Direct):
            require(isinstance(raw.answer, str) and raw.answer.strip(), "empty answer")
            result = run.deliver(("direct", "after_read", "step_limit")[step])
            result["answer"] = raw.answer
            if "boundary" in seed:
                result["trace"].update(boundary=seed["boundary"], calls=host.calls)
            bind_answer(result, seed, protocol)
            return result
        require(step < 2, "expected terminal answer")
        try:
            req = action(raw, run.shown, page_count, supplied=run.pages,
                         delivered=run.seed_refs | (run.picks - run.partial))
            if req["op"] == "search" and any(
                s.get("query") == req["query"].strip() and s.get("order") == req.get("order", "relevance")
                and s.get("like") == req.get("like") for s in run.steps
            ):
                raise ValueError("repeated search")
            if req["op"] == "neighbors" and int(req["id"][1:]) not in run.windows:
                raise ValueError("no verified unread neighbor")
            if req.get("end") and (not tail or not seed.get("bounded")):
                raise ValueError("unsupported ending")
        except (ValueError, RecursionError):
            check()
            raise ValueError("invalid native action sequence") from None
        run.steps.append(run.move(req))
        check()
