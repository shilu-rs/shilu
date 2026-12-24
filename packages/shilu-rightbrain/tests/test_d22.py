"""D23 read-first regressions with local, scripted decisions only."""

import json
from copy import deepcopy
from hashlib import sha256

import pytest
from shilu_rightbrain._investigation import action
from shilu_rightbrain.agentic import Direct
from shilu_rightbrain.query import EvidenceChanged
from test_agentic import PNG, Host, document, read, script, seed, state


@pytest.mark.parametrize("raw", [
    '{"op":"open","ids":["w1"]}', '{"op":"page","page":2}',
    '{"op":"stop","evidence":["w9"]}', '{"op":"open","ids":["w1","w2"]}',
])
def test_hard_reject_repeated_or_unissued_actions(raw):
    with pytest.raises(ValueError):
        action(raw, {"w1", "w2"}, 3, supplied=[2], delivered={"w1"})


def assert_receipt(receipt, original, view):
    body = original.encode()
    assert receipt["parent"]["quote_sha256"] == sha256(body).hexdigest()
    assert receipt["bytes"] == len(view.encode())
    assert receipt["text_sha256"] == sha256(view.encode()).hexdigest()
    start = receipt["raw_offset"]
    raw = view.strip("…").encode()
    assert start >= 0 and receipt["raw_length"] == len(raw)
    assert body[start:start + len(raw)] == raw
    assert receipt["raw_sha256"] == sha256(raw).hexdigest()


@pytest.mark.parametrize("index", [3, 6, 8])
def test_confirmation_beyond_leading_hits_preserves_all_view_receipts(index):
    host = Host(*(f"record {i}" for i in range(1, 10)))
    ref = f"w{index}"
    shown = {}

    def decide(system, content):
        ctx = state(system, content)
        if ctx["step"] == 1:
            return '{"op":"search","query":"record"}'
        shown.update((r["id"], r["text"]) for r in ctx["evidence"])
        return json.dumps({"op": "stop", "evidence": [ref]})

    result = read(host, decide, initial=seed())
    trace = result["trace"]
    assert result["witnesses"] == [index] and trace["decisions"][ref] == "explicit"
    assert trace["confirmed"] == [ref] and f"record {index}" in result["text"]
    assert trace["visible"].keys() == shown.keys() == {f"w{i}" for i in range(1, 9)}
    for handle, view in shown.items():
        assert_receipt(trace["visible"][handle], host.rows[int(handle[1:])], view)


def test_zero_action_direct_keeps_empty_seed_untouched_and_browse_body_private():
    host = Host("unopened body")
    initial = seed(browse_ids=[1])
    before = deepcopy(initial)

    def decide(system, content):
        ctx = state(system, content)
        assert ctx["step"] == 1 and ctx["neighbors"] == []
        assert "unopened body" not in str(content)
        return Direct("insufficient evidence")

    result = read(host, decide, initial=initial, attest=True)
    assert initial == before
    assert result["answer"] == "insufficient evidence"
    assert result["text"] == "" and result["images"] == () and not result["witnesses"]
    trace = result["trace"]
    assert trace["actions"] == 0 and not trace["visible"] and not trace["proof"]
    assert not trace["first_proof"]
    assert trace["seed_sha256"] == trace["delivery_sha256"] == sha256(b"").hexdigest()


def test_attested_direct_binds_each_seed_frame_and_excludes_browse_only():
    doc = document()
    frames = [seed(1)["text"], doc["text"]]
    initial = seed(1, text="\n".join(frames), docs={"d1": doc}, included_docs=["d1"], browse_ids=[2])
    result = read(Host("launch", "unopened"), script(Direct("done")), initial=initial, attest=True)
    assert result["answer"] == "done" and result["text"] == initial["text"]
    trace = result["trace"]
    assert not trace["visible"] and trace["first_proof"].keys() == {"w1", "d1"}
    for pos, ref in enumerate(("w1", "d1")):
        receipt = trace["first_proof"][ref]
        assert receipt["line"] == pos
        assert receipt["rendered_sha256"] == sha256(frames[pos].encode()).hexdigest()
        assert receipt["quote_sha256"] == trace["proof"][ref]["quote_sha256"]


@pytest.mark.parametrize("text", [
    "", seed(1)["text"].replace("launch", "forged"), seed(1)["text"].replace("w=1", "w=2"),
    seed(1)["text"] + "\n" + seed(1)["text"], seed(1)["text"][:-1],
])
def test_missing_forged_or_duplicate_seed_frame_blocks_first_decision(text):
    with pytest.raises(EvidenceChanged):
        read(Host("launch", "forged"), script(), initial=seed(1, text=text, browse_ids=[2]), attest=True)


@pytest.mark.parametrize("op, limit", [("open", 8192), ("search", 4096)])
def test_centered_read_then_direct_answer_binds_only_new_text(op, limit):
    host = Host("already supplied", "左" * 3500 + " violet " + "右" * 3500)
    initial = seed(1, text='data="[undated] w=1 (user) already supplied"\nphysical page 1', browse_ids=[2], images=(PNG,), pages=[1])
    shown = []

    def decide(system, content):
        ctx = state(system, content)
        assert "already supplied" not in str(content)
        if ctx["step"] == 1:
            assert {r["id"]: r["status"] for r in ctx["directory"]} == {
                "w1": "in_seed", "w2": "unopened",
            }
            assert "左" not in str(content) and "右" not in str(content)
            if op == "open":
                return '{"op":"open","ids":["w2"]}'
            return '{"op":"search","query":"violet"}'
        (row,) = ctx["evidence"]
        assert row["id"] == "w2" and row["actor"] == "user"
        left, right = row["text"].split("violet")
        assert min(len(left.encode()), len(right.encode())) >= limit // 2 - 10
        assert limit - 6 <= len(row["text"].encode()) <= limit
        shown.append(row["text"])
        return Direct("violet")

    result = read(host, decide, "violet", initial=initial)
    assert result["answer"] == "violet" and result["images"] == (PNG,)
    trace = result["trace"]
    assert trace["actions"] == 1 and trace["stop_reason"] == "after_read"
    assert trace["visible"].keys() == {"w2"}
    assert_receipt(trace["visible"]["w2"], host.rows[2], shown[0])
    assert trace["proof"]["w1"]["quote_sha256"] == sha256(host.rows[1].encode()).hexdigest()
    if op == "open":
        assert trace["read"] == ["w1", "w2"] and set(trace["delivered"]) == {"w1", "w2"}
    else:
        # The full search hit exceeds the automatic lead budget. Its view still needs a receipt.
        assert "w2" not in trace["delivered"] and result["text"] == initial["text"]


def test_all_document_titles_survive_menu_limit():
    docs = {f"d{i}": dict(document(), origin=f"file{i}", type="plain", as_of="2001-02-03")
            for i in range(1, 29)}

    def decide(system, content):
        ctx = state(system, content)
        if ctx["step"] == 1:
            assert len(ctx["attachments"]) == 28
            assert ctx["attachments"][-1]["title"] == "file28"
            assert "launch document" not in str(content)
            return '{"op":"open","ids":["d28"]}'
        (row,) = ctx["evidence"]
        assert row["id"] == "d28" and "launch document" in row["text"]
        return Direct("document")

    result = read(Host(), decide, initial=seed(docs=docs))
    assert result["trace"]["decisions"]["d28"] == "explicit"
    assert result["trace"]["visible"]["d28"]["parent"] == result["trace"]["proof"]["d28"]


def test_supplied_image_is_invalid_before_render():
    initial = seed(text="physical page 1",images=(PNG,), pages=[1])
    result = read(Host(), script({"op": "page", "page": 1}), initial=initial, pdf=b"x",
                  page_count=2, render=lambda *a, **kw: pytest.fail("re-rendered seed page"))
    assert result["trace"]["actions"] == 0 and result["images"] == (PNG,)
    assert result["trace"]["stop_reason"] == "invalid_action"
