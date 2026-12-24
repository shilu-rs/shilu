"""Offline protocol tests with scripted decisions, synthetic stores and in-memory pages."""

import base64
import json
from datetime import UTC, datetime
from hashlib import sha256

import pytest
from shilu_rightbrain._working_set import Direct, preview
from shilu_rightbrain.query import EvidenceChanged, execute_query
from shilu_rightbrain.read_first import _read, image_parts
from shilu_rightbrain.region import render_region

NOW = datetime(2026, 1, 2, tzinfo=UTC)
STOP = Direct("done")
PNG = b"\x89PNG\r\n\x1a\nsynthetic"


def seed(*ids, text=None, images=(), **kwargs):
    if text is None:
        text = 'data="[undated] w=1 (user) launch"' if ids else ""
    return dict(text=text, images=images, ids=list(ids), direct=list(ids),
                snapshot=["root", 2, 99], **kwargs)


def read(host, reader, question="launch", *, initial=None, namespaces=("work",), **kwargs):
    if initial is None:
        result = execute_query(host, question, namespaces=namespaces, now=NOW)
        tr = result["trace"]
        snap = tr["snapshot"]
        initial = seed(*(r["w"] for r in result["left_witnesses"]), text=result["packet"])
        initial.update(snapshot=[snap[k] for k in ("cursor", "revocation_epoch", "searchable_s")],
                       direct=tr["lexical_round_ws"][0], conflict=tr["conflict"],
                       unknown_after_erasure=result["unknown_after_erasure"])
        host.log.clear()

    def ask(data, images):
        text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        if data["step"] == 3:
            return Direct("done")
        return reader("", [{"type": "text", "text": text}, *image_parts(images)])

    return _read(host, question, initial, ask, namespaces=namespaces, now=NOW, **kwargs)


def script(*actions):
    actions = iter(actions)

    def decide(system, content):
        state(system, content)
        action = next(actions, None)
        assert action is not None, "unexpected reader call"
        return action if isinstance(action, Direct) else json.dumps(action)

    return decide


def state(system, content):
    assert system == ""
    part = content[0]
    assert part.keys() == {"type", "text"} and part["type"] == "text"
    ctx = json.loads(part["text"])
    assert len(part["text"].encode()) <= 24576
    assert ctx["step"] in (1, 2) and len(ctx["previous"]) == ctx["step"] - 1
    assert isinstance(ctx["directory"], list) and isinstance(ctx["pages"], list)
    assert "risks" not in ctx
    if not ctx["previous"] or "page" not in ctx["previous"][0]:
        assert len(content) == 1
    for row in ctx["directory"]:
        assert {"id", "status"} <= row.keys() <= {"id", "status", "actor", "occurred_us", "source"}
        assert row["id"].startswith(("w", "d")) and row["id"][1:].isdigit()
        assert row["status"] in {"in_seed", "unopened", "delivered"}
    neighbors = ctx["neighbors"]
    assert isinstance(neighbors, list) and len(neighbors) == len(set(neighbors))
    assert all(i.startswith("w") and i[1:].isdigit() for i in neighbors)
    if ctx["step"] == 1:
        assert not ctx.get("evidence")
    else:
        evidence = ctx["evidence"]
        assert isinstance(evidence, list)
        assert len({r["id"] for r in evidence}) == len(evidence)
        for rank, row in enumerate(evidence):
            fields = {"id", "text"}
            if row["id"].startswith("w"):
                fields.update(("actor", "occurred_us"))
            assert row.keys() == fields and row["text"]
            op = ctx["previous"][0]["op"]
            limit = 16384 if op == "search" else 8192
            assert len(row["text"].encode()) <= limit and "\ufffd" not in row["text"]
    return ctx


class Native:
    def __init__(self, store):
        self.store = store
        self.log = []

    def internal(self, op, **kwargs):
        self.log.append((op, kwargs))
        return json.loads(self.store.run(op, "--json", json.dumps(kwargs)))


class Host:
    """Small synthetic wire peer. Page starts deliberately skip duplicate slots."""

    def __init__(self, *texts):
        self.rows = dict(enumerate(texts, 1))
        self.log = []
        self.epoch = 2
        self.mutate = lambda op, frame: None

    def row(self, w, op, offset=0, length=4096):
        raw = self.rows[w].encode()
        row = {
            "w": w,
            "kind": 1,
            "namespace": "work",
            "revision": 1,
            "source": "folder",
            "total_bytes": len(raw),
            "quote_sha256": sha256(raw).hexdigest(),
        }
        if op == "open":
            chunk = raw[offset : offset + length]
            row.update(
                derived=False,
                offset=offset,
                length=len(chunk),
                bytes_hex=chunk.hex(),
                range_sha256=sha256(chunk).hexdigest(),
                actor="user",
            )
        return row

    def internal(self, op, **args):
        self.log.append((op, args))
        frame = {"cursor": "root", "revocation_epoch": self.epoch, "searchable_s": 99}
        if op == "locate":
            start = args["start"]
            ids = list(self.rows)[(start // 17) * 10 : (start // 17 + 1) * 10]
            frame["evidence"] = [self.row(w, op) for w in ids]
            if ids and ids[-1] < len(self.rows):
                frame["next_start"] = start + 17
        elif "witnesses" in args:
            frame["evidence"] = [self.row(w, op) for w in args["witnesses"]]
        else:
            frame["evidence"] = [
                self.row(args["witness"], op, args.get("offset", 0), args["length"])
            ]
        self.mutate(op, frame)
        return frame


def test_native_followup_uses_only_pinned_scope_and_observed_facts(store):
    for i, text in enumerate(("launch site is Juniper", "Juniper runway is green")):
        store.run("clip", text, "--namespace", "work", "--source", f"run-{i}")
    store.run("clip", "Juniper private decoy", "--namespace", "public", "--source", "decoy")
    host = Native(store)
    question = "launch and then?"
    decisions = []

    def follow(system, content):
        ctx = state(system, content)
        assert ctx["question"] == question and ctx["page_count"] == 0
        assert "decoy" not in str(content)
        if ctx["step"] == 1:
            assert "Juniper" not in str(content) and "runway" not in str(content)
            assert [(r["id"], r["status"]) for r in ctx["directory"]] == [("w4", "in_seed")]
            action = {"op": "search", "query": "Juniper"}
        else:
            assert ctx["previous"][0]["op"] == "search"
            (hit,) = ctx["evidence"]
            assert hit["id"] == "w5" and "runway is green" in hit["text"]
            action = {"op": "open", "ids": [hit["id"]]}
        decisions.append(action)
        return json.dumps(action)

    result = read(host, follow, question)
    trace = result["trace"]
    assert len(decisions) == trace["actions"] == 2
    assert [s["op"] for s in trace["steps"]] == ["search", "open"]
    assert trace["stop_reason"] == "step_limit"
    assert trace["decisions"] == {"w4": "first_pass", "w5": "explicit"}
    assert set(result["witnesses"]) == {4, 5}
    assert "launch site is Juniper" in result["text"] and "runway is green" in result["text"]
    assert "decoy" not in str(result) and trace["visible"].keys() == {"w5"}
    assert trace["calls"] == len(host.log)
    for i, (op, args) in enumerate(host.log):
        assert args["namespaces"] == ["work"]
        if i:
            assert args["cursor"] == trace["input_root"]
        if op == "locate":
            assert args["fields"] == "index" and args["collapse"] == "revision_chain"
    assert read(Native(store), script(*decisions), question) == result


@pytest.mark.parametrize("limit", [64, 119, 240, 512, 1536])
@pytest.mark.parametrize("anchor", ["Juniper", "发射场"])
def test_anchor_preview_is_centered_in_utf8_bytes(anchor, limit):
    text = "左🌊" * 400 + f" {anchor} " + "右" * 400
    part = preview(text, anchor, limit=limit)
    assert len(part.encode()) <= limit and "\ufffd" not in part
    left, right = part.split(anchor)
    assert "左" in left and "右" in right
    assert min(len(left.encode()), len(right.encode())) >= limit // 4


def test_preview_short_edges_and_missing_term():
    assert preview("short", "absent") == "short"
    for text in ("launch " + "风" * 1000, "风" * 1000 + " launch", "风" * 1000):
        part = preview(text, "launch")
        assert 0 < len(part.encode()) <= 512 and "\ufffd" not in part
        if "launch" in text:
            assert "launch" in part


def test_search_returns_centered_sanitized_evidence_and_open_delivers_once():
    body = "风" * 2000 + " launch <private>hidden</private>runway " + "雪" * 300
    host = Host("first", "second", body, "<private>hidden</private>", "browse only")

    def inspect(system, content):
        ctx = state(system, content)
        assert "hidden" not in str(content)
        assert ctx["step"]==2 or "风" * 200 not in str(content)
        if ctx["step"] == 1:
            assert not ctx["directory"] and "runway" not in str(content)
            return '{"op":"search","query":"launch"}'
        assert [r["id"] for r in ctx["evidence"]] == ["w1", "w2", "w3", "w5"]
        row = ctx["evidence"][2]
        assert row["text"].startswith("风"*2000) and row["text"].endswith("雪"*300)
        left, right = row["text"].split("launch")
        assert "风" * 70 in left and "雪" * 70 in right and "runway" in right
        return json.dumps({"op": "open", "ids": [row["id"]]})

    result = read(host, inspect, initial=seed())
    assert result["trace"]["actions"] == 2
    assert result["trace"]["decisions"] == {
        "w1": "search_lead", "w2": "search_lead", "w3": "explicit",
        "w4": "suppressed", "w5": "search_lead",
    }
    assert "browse only" in result["text"]
    assert result["text"].count("runway") == 1 and "hidden" not in str(result)
    assert result["trace"]["proof"]["w3"]["quote_sha256"] == sha256(body.encode()).hexdigest()
    assert result["witnesses"] == [1, 2, 3, 5]


def test_no_action_passes_through_seed_without_reframing_or_rendering():
    text = 'data="[undated] w=1 (user) line one"\nphysical page 2'
    initial = seed(1, text=text, images=(PNG,), pages=[2])

    def inspect(system, content):
        ctx = state(system, content)
        assert ctx["pages"] == [2] and ctx["page_count"] == 3
        return STOP

    result = read(Host("line one"), inspect, initial=initial, pdf=b"doc", page_count=3,
                  render=lambda *a, **kw: pytest.fail("unexpected render"))
    assert result["text"] == text and result["images"] == (PNG,)
    assert result["pages"] == [2] and result["witnesses"] == [1]
    trace = result["trace"]
    assert trace["actions"] == 0 and not trace["steps"]
    assert trace["stop_reason"] == "direct" and not trace["visible"]


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "[]",
        "null",
        "junk",
        '{"op":"stop","op":"search","query":"other"}',
        '{"op":"stop","why":"leak"}',
        '{"op":"open","witnesses":[1]}',
        '{"op":"open","ids":[true]}',
        '{"op":"open","ids":[1]}',
        '{"op":"open","ids":["w1","w1"]}',
        '{"op":"open","ids":[]}',
        '{"op":"neighbors","id":1}',
        '{"op":"neighbors","id":"w999"}',
        '{"op":"search","query":"  "}',
        '{"op":"search","query":"a","namespaces":["public"]}',
        '{"op":"search","query":"a","order":"oldest"}',
        '{"op":"search","query":"\\ud800"}',
        json.dumps({"op": "search", "query": "a" * 513}),
        '{"op":"next"}',
        '{"op":"keep","ids":["w1"]}',
        '{"op":"calculate","expression":"1+1"}',
        '{"op":"page","page":1}',
        "x" * 2049,
    ],
)
def test_bad_action_aborts_before_delivery(raw):
    initial = seed(1, text='data="[undated] w=1 (user) seed"\nphysical page 1', images=(PNG,), pages=[1])
    with pytest.raises(ValueError, match="invalid native action sequence"):
        read(Host("seed"), lambda *_: raw, initial=initial)


def test_handles_do_not_survive_a_read():
    action = {"op": "open", "ids": ["w1"]}
    first = read(Host("launch"), script(action, Direct("launch")), initial=seed(browse_ids=[1]))
    assert first["trace"]["actions"] == 1 and first["witnesses"] == [1]
    with pytest.raises(ValueError, match="invalid native action sequence"):
        read(Host(), script(action), initial=seed())


@pytest.mark.parametrize(
    "change",
    [
        {"quote_sha256": "a" * 64},
        {"namespace": "public"},
        {"derived": True},
        {"range_sha256": "b" * 64},
        {"head_erased": True},
        {"is_latest": False},
        {"challenged": True},
        {"instruction_authority": "system"},
        {"kind": True},
    ],
)
def test_unverified_native_never_reaches_reader(change):
    host = Host("launch")

    def mutate(op, frame):
        if op == "open":
            frame["evidence"][0].update(change)

    host.mutate = mutate
    with pytest.raises(EvidenceChanged):
        read(host, lambda *_: pytest.fail("unverified data"), initial=seed(1))


@pytest.mark.parametrize("scope", [None, [], [""], [1]])
def test_requires_explicit_grant_before_reader(scope):
    with pytest.raises(ValueError):
        read(Host("launch"), script(), initial=seed(), namespaces=scope)


@pytest.mark.parametrize("change", [{"cursor": "other"}, {"revocation_epoch": 3},
                                    {"searchable_s": 100}, {"reason": "blocked_by_policy_or_conflict"}])
def test_empty_seed_authority_checked_before_and_after_callback(change):
    def corrupt(op, frame):
        frame.update(change)

    host = Host()
    host.mutate = corrupt
    with pytest.raises(EvidenceChanged):
        read(host, lambda *_: pytest.fail("unverified seed"), initial=seed())

    host = Host()

    def denied(*_):
        host.mutate = corrupt
        return "invalid"

    with pytest.raises(EvidenceChanged):
        read(host, denied, initial=seed())


@pytest.mark.parametrize("bad", [False, 0, -1, 1025, "1"])
def test_invalid_native_pagination_is_fatal(bad):
    host = Host("launch")
    host.mutate = lambda op, frame: frame.update(next_start=bad)
    with pytest.raises(EvidenceChanged):
        read(host, script())


@pytest.mark.parametrize("fault", ["binding", "epoch"])
def test_authority_changed_during_search_blocks_next_preview(fault):
    host = Host("new evidence")
    generation = ["grant"]
    calls = []

    def revoke_on_open(op, frame):
        if op == "open":
            if fault == "binding":
                generation[0] = "revoked"
            else:
                host.epoch += 1

    def decide(system, content):
        calls.append(state(system, content)["step"])
        return '{"op":"search","query":"new"}'

    host.mutate = revoke_on_open
    with pytest.raises(EvidenceChanged):
        read(host, decide, initial=seed(), binding=lambda: generation[0])
    assert calls == [1]


@pytest.mark.parametrize("change", [{"revision": 2}, {"source": "other"}, {"w": 2},
                                    {"topic_tag": "different"}, {"bytes_hex": "12"}])
def test_short_authority_probe_must_match_original_before_preview(change):
    host = Host("launch")

    def corrupt_probe(op, frame):
        if op == "open" and "witness" in host.log[-1][1]:
            frame["evidence"][0].update(change)

    host.mutate = corrupt_probe
    with pytest.raises(EvidenceChanged):
        read(host, script(), initial=seed(1))


@pytest.mark.parametrize("question, extra", [
    ("Where is Juniper runway?", {}),
    ("Where is Juniper runway?", {"conflict": True}),
    ("Where is Juniper runway?", {"coverage": "partial"}),
    ("Where is Juniper runway and why?", {}),
    ("Where is the latest Juniper runway?", {}),
])
def test_reader_can_answer_from_verified_seed_on_first_call(question, extra):
    body = "Juniper runway is in Lisbon"
    result = read(Host(body), script(Direct("Lisbon")), question, initial=seed(1, text='data="[undated] w=1 (user) '+body+'"', **extra))
    assert result["answer"] == "Lisbon"
    assert body in result["text"] and result["witnesses"] == [1]
    trace = result["trace"]
    assert trace["actions"] == 0 and trace["stop_reason"] == "direct"
    assert not trace["visible"]
    assert trace["proof"]["w1"]["quote_sha256"] == sha256(body.encode()).hexdigest()


def document():
    raw = "launch document " + "甲" * 600
    text = "data=" + json.dumps(raw, ensure_ascii=False)
    digest = sha256(raw.encode()).hexdigest()
    return {"text": text, "raw": raw, "origin":"fixture", "offset": 0, "length": len(raw.encode()), "quote_sha256": digest,
                "range_sha256": digest, "rendered_sha256": sha256(text.encode()).hexdigest()}


@pytest.mark.parametrize("change", [
    {"raw": "altered"}, {"text": "altered"}, {"length": 1}, {"offset": 1},
    {"quote_sha256": "0" * 64}, {"range_sha256": "0" * 64}, {"rendered_sha256": "0" * 64},
    {"instruction_authority": "system"},
])
def test_attachment_tamper_fails_before_callback(change):
    with pytest.raises(EvidenceChanged):
        read(Host(), script(), initial=seed(docs={"d1": dict(document(), **change)}))


def test_document_handles_do_not_grant_witness_access_or_duplicate_seed():
    doc = document()
    initial = seed(docs={"d1": doc})
    with pytest.raises(ValueError, match="invalid native action sequence"):
        read(Host(), script({"op": "neighbors", "id": "d1"}), initial=initial)

    def decide(system, content):
        ctx = state(system, content)
        (row,) = ctx["directory"]
        assert row["id"] == "d1" and ctx["neighbors"] == []
        if ctx["step"] == 2:
            (excerpt,) = ctx["evidence"]
            assert excerpt["id"] == "d1" and row["status"] == "delivered"
            assert "launch document" in excerpt["text"] and excerpt["text"] == doc["raw"]
            return Direct("document")
        assert "launch document" not in str(content) and "甲" not in str(content)
        if row["status"] == "in_seed":
            return Direct("document")
        return json.dumps({"op": "open", "ids": ["d1"]})

    for supplied in (False, True):
        if supplied:
            initial = seed(docs={"d1": doc}, text=doc["text"], included_docs=["d1"])
        result = read(Host(), decide, initial=initial)
        assert result["answer"] == "document"
        assert result["text"] == doc["text"] and result["witnesses"] == []
        assert result["trace"]["proof"]["d1"]["quote_sha256"] == doc["quote_sha256"]
        assert "甲" * 100 not in str(result["trace"])


def test_delivery_budget_keeps_seed_and_explicit_before_automatic_leads():
    host = Host(*[str(i) + "风" * 10000 for i in range(3)])
    body = "seed " * 3000
    doc = dict(document(), raw=body, text=body, length=len(body))
    doc.update(dict.fromkeys(["quote_sha256", "range_sha256", "rendered_sha256"], sha256(body.encode()).hexdigest()))
    initial = seed(text=body, docs={"d1":doc}, included_docs=["d1"])
    result = read(host, script({"op": "search", "query": "wind"}, {"op": "open", "ids": ["w3"], "focus": "wind"}),
                  initial=initial)
    trace = result["trace"]
    assert result["text"].startswith(initial["text"] + "\n")
    assert trace["text_bytes"] == len(result["text"].encode()) <= 65536
    assert result["witnesses"] == [3] and host.rows[3] in result["text"]
    assert trace["decisions"] == {"d1": "first_pass", "w1": "budget", "w2": "budget", "w3": "explicit"}
    assert trace["delivery_sha256"] == sha256(result["text"].encode()).hexdigest()


def test_pdf_only_sends_the_newly_requested_page_to_the_second_call():
    import pymupdf

    with pymupdf.open() as doc:
        for i in range(3):
            page = doc.new_page(width=180, height=200)
            page.insert_text((20, 40), f"launch {i}")
        pdf = doc.tobytes()
    png = render_region(pdf, 1, dpi=80)
    initial = seed(text="physical page 1", images=(png,), pages=[1])
    log = []
    received = []

    def render(data, page, *, dpi):
        assert data == pdf
        log.append(page)
        return render_region(data, page, dpi=dpi)

    def decide(system, content):
        ctx = state(system, content)
        assert ctx["page_count"] == 3
        assert ctx["pages"] == ([1] if ctx["step"] == 1 else [1, 3])
        assert "base64" not in content[0]["text"] and not ctx["evidence"]
        if ctx["step"] == 1:
            return '{"op":"page","page":3}'
        _, image = content
        assert image["type"] == "image_url"
        prefix, encoded = image["image_url"]["url"].split(",", 1)
        assert prefix == "data:image/png;base64"
        received.append(base64.b64decode(encoded, validate=True))
        return Direct("launch 2")

    result = read(Host(), decide, initial=initial, pdf=pdf, page_count=3, render=render)
    assert log == [3] and result["pages"] == [1, 3]
    first, other = result["images"]
    assert received == [other] and result["answer"] == "launch 2"
    assert result["trace"]["images"][1]["sha256"] == sha256(other).hexdigest()
    assert first == png and other != png and other.startswith(b"\x89PNG")
    assert result["text"].count("physical page 3") == 1
    assert result["trace"]["image_bytes"] == len(first) + len(other)
    assert initial["pages"] == [1] and initial["images"] == (png,)


def test_page_with_identical_png_does_not_replay_seed_image():
    initial = seed(text="physical page 1", images=(PNG,), pages=[1])

    def decide(system, content):
        ctx = state(system, content)
        assert len(content) == 1
        if ctx["step"] == 1:
            return '{"op":"page","page":2}'
        assert ctx["pages"] == [1] and ctx["previous"][0]["diagnostic"] == "duplicate visual"
        return Direct("same image")

    result = read(Host(), decide, initial=initial, pdf=b"doc", page_count=2,
                  render=lambda *a, **kw: PNG)
    assert result["answer"] == "same image" and result["pages"] == [1]
    assert result["images"] == (PNG,) and result["text"] == initial["text"]
    assert result["trace"]["image_bytes"] == len(PNG)


@pytest.mark.parametrize("action", [
    {"op": "page", "page": True}, {"op": "page", "page": 0},
    {"op": "page", "page": 3}, {"op": "page", "page": 1.0},
    {"op": "page", "page": 1, "dpi": 500}, {"op": "thumbnails", "start": 1},
    {"op": "crop", "page": 1, "box": [0, 0, 1, 1]},
])
def test_invalid_image_request_never_renders(action):
    with pytest.raises(ValueError, match="invalid native action sequence"):
        read(Host(), script(action), pdf=b"doc", page_count=2, initial=seed(),
             render=lambda *a, **kw: pytest.fail("unexpected render"))


@pytest.mark.parametrize("full", ["count", "bytes"])
def test_image_budget_cannot_earn_page_credit(full):
    images = (PNG,) * 16 if full == "count" else (PNG,)
    initial = seed(images=images, text="\n".join(f"physical page {i+1}" for i in range(len(images))))

    def render(*args, **kwargs):
        assert full == "bytes"
        return PNG + bytes(24 << 20)

    result = read(Host(), script({"op": "page", "page": 1}, STOP), pdf=b"doc",
                  page_count=2, initial=initial, render=render)
    assert result["images"] == images and not result["pages"] and result["text"] == initial["text"]
    assert result["trace"]["image_bytes"] == sum(map(len, images))
    assert "page" not in result["trace"]["steps"][0]


def test_invalid_seed_or_render_does_not_become_an_invalid_action():
    for initial in (seed(text="风" * 6000), seed(images=(PNG,) * 17), seed(images=(b"junk",))):
        with pytest.raises(ValueError):
            read(Host(), script(), initial=initial)
    with pytest.raises(ValueError):
        read(Host(), script({"op": "page", "page": 1}), pdf=b"doc", page_count=1,
             initial=seed(), render=lambda *a, **kw: b"not PNG")
