"""Protocol contracts exercised without any external model."""

import json
from hashlib import sha256

import pytest
from shilu_rightbrain.agentic import read_agentic
from shilu_rightbrain.query import EvidenceChanged
from shilu_rightbrain.read_first import read_full
from shilu_rightbrain.signals import live_original
from test_agentic import NOW, Host, seed


def test_append_history_is_live_but_not_a_replacement():
    row = {"family_kind": "append_container", "is_latest": False}
    assert live_original(row)
    for flag in (
        "erased",
        "challenged",
        "derived",
        "revoked",
        "head_erased",
        "superseded",
    ):
        assert not live_original(dict(row, **{flag: True}))
    assert not live_original(dict(row, revision_chain=True))
    assert not live_original(dict(row, family_kind="revision_chain"))
    assert not live_original({"family_kind": "revision_chain"})
    assert live_original({"family_kind": "revision_chain", "is_latest": True})


def test_disclosure_survives_unknown_frames_and_append_history():
    h = Host("launch")

    def mutate(op, frame):
        frame.update(conflict=True, unknown_after_erasure=True)
        for r in frame["evidence"]:
            r.update(family_kind="append_container", is_latest=False)

    h.mutate = mutate

    def call(phase, messages, options, images):
        assert json.loads(messages[1]["content"][-1]["text"])["disclosure"] == {
            "unknown_after_erasure": True,
            "conflict": True,
        }
        return {"answer": "incomplete"}

    result = read_full(
        h, reader=("system", "q"), seed=seed(1), call=call, namespaces=["work"], now=NOW
    )
    assert result["binding"]["conflict"] and result["binding"]["unknown_after_erasure"]
    assert (
        result["binding"]["first_pass"]["w1"]["quote_sha256"]
        == sha256(b"launch").hexdigest()
    )


def test_default_attestation_and_hard_revocation():
    for change in [
        {"revoked": True},
        {"family_kind": "revision_chain", "is_latest": False},
        {},
    ]:
        h = Host("launch")

        def mutate(op, frame, change=change):
            frame["unknown_after_erasure"] = True
            for r in frame["evidence"]:
                r.update(change)

        h.mutate = mutate
        bad = seed(1) if change else seed(1, text="invented")
        with pytest.raises(EvidenceChanged):
            read_agentic(
                h,
                "q",
                decide=lambda *_: pytest.fail(),
                initial=bad,
                namespaces=["work"],
                now=NOW,
            )


def test_terminal_request_extends_tool_history_only():
    host = Host("launch", "violet fields", "green fields")
    sent = []

    def call(phase, messages, opts, images):
        assert not images and "draft" not in str(messages)
        assert messages[: len(sent)] == sent
        sent[:] = messages
        assert "open" not in [t["function"]["name"] for t in opts.get("tools", [])]
        if phase == "read3":
            assert opts == {"tool_choice": "none"} and len(messages) == 6
            return {"answer": "final"}
        if phase == "read2":
            assert [
                r["text"] for r in json.loads(messages[-1]["content"])["evidence"]
            ] == ["violet fields", "green fields"]
        return {
            "answer": "draft",
            "tool_call": {
                "type": "function",
                "id": phase,
                "function": {
                    "name": "search",
                    "arguments": json.dumps({"query": phase}),
                },
            },
        }

    x = read_full(
        host,
        reader=("read", "q"),
        seed=seed(1),
        call=call,
        namespaces=["work"],
        now=NOW,
    )
    assert x["answer"] == "final" and len(x["binding"]["discarded"]) == 2
    assert x["binding"]["answer_view"]["slices"] == {"w2": 13, "w3": 12}
    assert len(x["binding"]["requests"]) == 3


def test_long_read_requires_focused_section_and_binds_both_ranges():
    h = Host("a " * 5000 + "violet " + "b " * 5000 + "iris")

    def send(phase, messages, opts, images):
        if phase == "read3":
            assert "iris" in json.loads(messages[-1]["content"])["evidence"][0]["text"]
            return {"answer": "ok"}
        if phase == "read1":
            name, args = "search", {"query": "violet"}
        else:
            assert json.loads(messages[-1]["content"])["sections"] == ["w1"]
            name, args = "open", {"ids": ["w1"], "focus": "iris"}
        return {
            "tool_call": {
                "type": "function",
                "id": phase,
                "function": {"name": name, "arguments": json.dumps(args)},
            }
        }

    x = read_full(
        h, reader=("read", "q"), seed=seed(), call=send, namespaces=["work"], now=NOW
    )
    assert set(x["binding"]["tool_views"]) == {"w1", "w1@2"}
    assert x["binding"]["tool_views"]["w1@2"]["raw_offset"] > 0


def test_terminal_cannot_emit_another_tool():
    def call(phase, *_):
        return {
            "tool_call": {
                "type": "function",
                "id": phase,
                "function": {
                    "name": "search",
                    "arguments": json.dumps({"query": phase}),
                },
            }
        }

    with pytest.raises(ValueError, match="unissued function"):
        read_full(
            Host("first"),
            reader=("read", "q"),
            seed=seed(),
            call=call,
            namespaces=["work"],
            now=NOW,
        )
