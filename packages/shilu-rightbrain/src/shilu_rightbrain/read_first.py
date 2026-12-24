"""Attested, two-hop read-first SDK. A caller supplies only the model transport."""

import base64
import json
from hashlib import sha256

from ._investigation import action
from ._working_set import Direct


def sha(data):
    return sha256(data).hexdigest()


def encode(value):
    return json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def image_parts(images):
    return [
        {
            "type": "image_url",
            "image_url": {
                "url": "data:image/png;base64," + base64.b64encode(i).decode("ascii")
            },
        }
        for i in images
    ]


def packet_hash(text, images):
    return sha(
        encode([{"type": "text", "text": text}, *image_parts(images)])
        if images
        else text.encode()
    )


def _tool(name, description, fields, required):
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": fields,
                "required": required,
                "additionalProperties": False,
            },
        },
    }


def tools(state, bounded):
    handles = {r["id"]: r["status"] for r in state["directory"]}
    titles = {
        v["id"]
        for v in state["attachments"]
        if v["id"].startswith("d")
        and (v.get("title") or "").strip()
        and v["title"].strip() != v["id"]
    }
    handles.update({i: "unopened" for i in sorted(titles)})
    shown = list(handles)
    sections = state.get("sections", [])
    unopened = sorted(titles | set(sections))
    witnesses = [i for i in shown if i.startswith("w")]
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
            "type": "string",
            "enum": witnesses,
            "description": "Restrict search to this handle's source namespace.",
        }
    result = [
        _tool(
            "search",
            hint
            + "Read matching originals directly. Search again only for a different missing fact.",
            terms,
            ["query"],
        )
    ]
    if unopened:
        result.append(
            _tool(
                "open",
                "Read a titled attachment, or focus on a specific section of a long result.",
                dict(
                    ids={
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 8,
                        "items": {"type": "string", "enum": unopened},
                    },
                    **(
                        {
                            "focus": {
                                "type": "string",
                                "description": "Required for a long result. Give one ID and the section terms.",
                            }
                        }
                        if sections
                        else {}
                    ),
                ),
                ["ids"],
            )
        )
    if state["neighbors"]:
        fields = {"id": {"type": "string", "enum": state["neighbors"]}}
        if bounded:
            fields["end"] = {
                "type": "boolean",
                "description": "Inspect the end of the same source.",
            }
        result.append(
            _tool("neighbors", "Read adjacent same-source originals.", fields, ["id"])
        )
    if state["page_count"]:
        remaining = [
            i for i in range(1, state["page_count"] + 1) if i not in state["pages"]
        ]
        if remaining:
            result.append(
                _tool(
                    "page",
                    "Request an unseen physical page.",
                    {"page": {"type": "integer", "enum": remaining}},
                    ["page"],
                )
            )
    return result


def _fields(pairs):
    data = dict(pairs)
    require(len(pairs) == len(data), "duplicate fields")
    return data


class ReadFirst:
    def __init__(self, reader, seed):
        self.reader = reader
        self.seed = seed
        self.previous = None
        self.prefix = None
        self.stripped = []
        self.visible = {}
        self.images = []
        self.requests = []

    def prepare(self, state, new_images=()):
        text = state["question"]
        require(text == self.reader[1], "task changed")
        rows = state["directory"]
        require(
            all(
                set(r) <= {"id", "status", "actor", "occurred_us", "source"}
                for r in rows
            ),
            "directory content",
        )
        require(
            all(
                set(r) <= {"id", "title", "type", "as_of", "status"}
                and r.get("status", "unopened") == "unopened"
                for r in state["attachments"]
            ),
            "attachment content",
        )
        if state["step"] == 1:
            require(
                not state["evidence"] and not new_images,
                "initial evidence outside seed",
            )
            meta = {
                k: state[k]
                for k in ("attachments", "pages", "page_count", "as_of", "coverage")
            }
            meta["handles"] = [
                [r["id"], r["status"], r.get("source", "")] for r in rows
            ]
            if state.get("disclosure"):
                meta["disclosure"] = state["disclosure"]
            meta["neighbors"] = state["neighbors"]
            if "boundary" in state:
                meta["boundary"] = state["boundary"]
            prompt = [{"type": "text", "text": text}]
            if self.seed.text:
                prompt.extend([{"type": "text", "text": self.seed.text}])
            prompt.append({"type": "text", "text": encode(meta).decode()})
            self.prefix = [
                {"role": "system", "content": self.reader[0]},
                {"role": "user", "content": prompt},
            ]
            return (
                self.prefix
                if not self.seed.images
                else [
                    self.prefix[0],
                    {"role": "user", "content": prompt + image_parts(self.seed.images)},
                ]
            )
        require(
            self.previous is not None and self.prefix is not None,
            "missing tool request",
        )
        for v in state["evidence"]:
            key = v.get("view", v["id"])
            require(key not in self.visible, "duplicate exposure")
            self.visible[key] = sha(v["text"].encode())
        tool_result = {k: state[k] for k in ("evidence", "neighbors", "pages")}
        for field in ("sections", "disclosure"):
            if field in state:
                tool_result[field] = state[field]
        msg = [
            *self.prefix,
            {"role": "assistant", "content": None, "tool_calls": [self.previous]},
            {
                "role": "tool",
                "tool_call_id": self.previous["id"],
                "content": encode(tool_result).decode(),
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
            require(
                not answer.strip().startswith(("{", "```json")),
                "text is not a native action",
            )
            return Direct(answer)
        require(
            tool.get("type") == "function"
            and isinstance(tool.get("id"), str)
            and tool["id"],
            "invalid native call",
        )
        fn = tool["function"]
        spec = next(
            (
                t["function"]["parameters"]
                for t in offered
                if t["function"]["name"] == fn["name"]
            ),
            None,
        )
        require(spec is not None, "unissued function")
        args = json.loads(fn["arguments"], object_pairs_hook=_fields)
        require(
            type(args) is dict
            and set(spec["required"]) <= args.keys() <= spec["properties"].keys(),
            "bad arguments",
        )
        for key, value in args.items():
            prop = spec["properties"][key]
            if "enum" in prop:
                require(
                    value in prop["enum"] and type(value) is type(prop["enum"][0]),
                    "unissued handle",
                )
            if key == "ids":
                require(
                    type(value) is list
                    and 1 <= len(value) <= 8
                    and all(i in prop["items"]["enum"] for i in value)
                    and len(set(value)) == len(value),
                    "unissued id",
                )
        native = json.dumps(dict(op=fn["name"], **args), ensure_ascii=False)
        if fn["name"] == "open":
            sections = set(state.get("sections", []))
            if sections.intersection(args["ids"]) or "focus" in args:
                require(
                    len(args["ids"]) == 1
                    and args["ids"][0] in sections
                    and "focus" in args,
                    "invalid section",
                )

        handles = {v["id"] for v in state["directory"] + state["attachments"]} | set(
            state.get("sections", [])
        )
        action(native, handles, state["page_count"], supplied=state["pages"])
        # Discard all co-emitted prose, including possible draft text.
        # Only the native call can enter the dialogue prefix.
        if answer:
            raw = answer.encode("utf-8")
            require(len(raw) <= 512, "mixed answer and action")
            self.stripped.append(
                {"content_sha256": sha(raw), "content_bytes": len(raw)}
            )
        elif result.get("discarded"):
            info = result["discarded"]
            require(
                set(info) == {"content_sha256", "content_bytes"}
                and type(info["content_bytes"]) is int
                and 0 < info["content_bytes"] <= 512
                and len(info["content_sha256"]) == 64,
                "mixed answer and action",
            )
            self.stripped.append(info)
        self.previous = {
            "id": tool["id"],
            "type": "function",
            "function": {"name": fn["name"], "arguments": fn["arguments"]},
        }
        return native


def bind_answer(result, seed, protocol=None):
    """Bind answer-visible material separately from the projected export packet."""
    trace = result["trace"]
    from ._read_boundary import initial_stamp
    require(initial_stamp(seed, None) == (trace["input_root"], trace["revocation_epoch"], trace["searchable_s"]),
            "answer snapshot changed")
    answer = result["answer"]
    packet = result
    views = trace["visible"]
    require(
        set(trace["first_proof"])
        == set(seed.get("included_docs", [])) | {f"w{i}" for i in seed.get("ids", [])},
        "missing seed receipt",
    )
    ids = [sha(i) for i in packet["images"]]
    if protocol:
        require(
            protocol.visible == {i: v["text_sha256"] for i, v in views.items()},
            "unbound tool view",
        )
        require(protocol.images == ids, "image visibility mismatch")
    requests = protocol.requests if protocol else []
    trace["requests"] = requests
    trace["progress_stripped"] = protocol.stripped if protocol else []
    slices = {i: v["bytes"] for i, v in views.items()}
    size = len(seed["text"].encode())
    trace["answer_view"] = {
        "phase": "read" + str(len(requests)) if requests else "callback",
        "request": requests[-1] if requests else None,
        "images": protocol.last_images if protocol else [],
        "sent_images": ids if protocol else [],
        "prefix_sha256": trace["seed_sha256"],
        "prefix_bytes": size,
        "slices": slices,
        "full_refs": list(trace["first_proof"]),
        "evidence_bytes": size + sum(slices.values()),
    }
    require(
        sha(packet["text"].encode()) == trace["delivery_sha256"], "delivery changed"
    )

    proofs = trace["proof"]
    for ref, p in proofs.items():
        require(
            p["length"] > 0
            and p["offset"] >= 0
            and len(p["quote_sha256"]) == 64
            and p["range_sha256"] == p["quote_sha256"]
            and (p.get("source") or p.get("origin"))
            and trace["decisions"][ref] in ("first_pass", "explicit", "search_lead"),
            "unbound read",
        )
    require(
        [x["sha256"] for x in trace["images"]]
        == [sha(img) for img in packet["images"]],
        "image drift",
    )
    receipt = {
        "root": trace["input_root"],
        "epoch": trace["revocation_epoch"],
        "seq": trace["searchable_s"],
        "coverage": trace["coverage"],
        "conflict": trace["conflict"],
        "unknown_after_erasure": trace["unknown_after_erasure"],
        "originals": proofs,
        "tool_views": trace["visible"],
        "answer_view": trace["answer_view"],
        "discarded": trace["progress_stripped"],
        "first_pass": trace["first_proof"],
        "seed_text_sha256": trace["seed_sha256"],
        "requests": trace["requests"],
        "images": trace["images"],
        "answer_sha256": sha(answer.encode()),
        "packet": packet_hash(packet["text"], packet["images"]),
    }
    if "boundary" in trace:
        receipt["boundary"] = trace["boundary"]
    result["binding"] = dict(receipt, binding=sha(encode(receipt)))


def read_full(host, *, reader, seed, call, **options):
    """call(phase, messages, options, images) returns text or a native tool call."""
    from types import SimpleNamespace

    from .agentic import read_agentic

    require(options.get("attest", True) is True, "attestation required")
    from ._read_boundary import scoped

    host, seed = scoped(
        host, reader[1], seed, options.get("now"), options.get("known_at"), options["namespaces"]
    )
    protocol = ReadFirst(
        reader, SimpleNamespace(text=seed["text"], images=seed["images"])
    )

    def decide(_, content):
        state = json.loads(content[0]["text"])
        step = state["step"]
        if "boundary" in seed:
            state["boundary"] = seed["boundary"]
        images = (
            seed["images"]
            if step == 1
            else tuple(
                base64.b64decode(v["image_url"]["url"].split(",", 1)[1], validate=True)
                for v in content[1:]
            )
        )
        if step > 1:
            require(
                not set(protocol.images).intersection(map(sha, images)),
                "duplicate page",
            )
        messages = protocol.prepare(state, images if step > 1 else ())
        offered = tools(state, bool(seed.get("bounded"))) if step < 3 else []
        settings = {"tool_choice": "none"}
        if offered:
            settings.update(
                tools=offered, tool_choice="auto", parallel_tool_calls=False
            )
        digest = sha(encode([messages, settings]))
        record = call(f"read{step}", messages, settings, images)
        require(sha(encode([messages, settings])) == digest, "request changed")
        protocol.requests.append(record.get("request", digest))
        protocol.last_images = list(map(sha, images))
        protocol.images.extend(protocol.last_images)
        return protocol.accept(record, state, offered)

    result = read_agentic(
        host, reader[1], decide=decide, finish=decide, initial=seed, **options
    )
    if "boundary" in seed:
        result["trace"]["boundary"] = seed["boundary"]
        result["trace"]["calls"] = host.calls
    bind_answer(result, seed, protocol)
    return result
