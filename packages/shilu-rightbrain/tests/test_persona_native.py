"""Exercise the native scan, range opens and erasure on disposable stores."""
from dataclasses import replace
from hashlib import sha256
import json
import subprocess

import pytest

from shilu_rightbrain.native_reader import NativeReader
from shilu_rightbrain.persona import PersonaCache, Window, persona_packet

WINDOW = Window("work", "a" * 20, "b" * 64)
QUESTION = "Draft a project update in my usual style"
CANARY = "星河回响-9421"


def record(text, namespace="work", **meta):
    tags = dict(speaker="user", actor="user", scope="work", cwd_root=WINDOW.cwd_root, topic_tag=WINDOW.topic_tag)
    return dict(text=text, namespace=namespace, private_meta={**tags, **meta})


def ingest(store, *rows):
    data = "".join(json.dumps(dict(r, source=f"session-{i}")) + "\n" for i, r in enumerate(rows))
    return json.loads(subprocess.check_output([*store.client._prefix, "import", "--jsonl", "-"],
                                              input=data, text=True))["witness_ids"]


def read(store, grants=("public", "work")):
    return NativeReader(store.binary, store.db, store.trust, grants)


def no_vectors(store):
    root = store.db.parent
    assert not list(root.rglob("*.vec"))
    assert not list(root.rglob("vector"))
    assert json.loads(store.run("doctor"))["memo"] == "absent"


def check_packet(packet, expected):
    assert not packet["abstain"], packet["reason"]
    assert packet["derived_bytes_to_reader"] == 0
    rows = packet["left_witnesses"]
    assert [r["text"] for r in rows] == expected
    for row in rows:
        assert row["derived"] is False and row["speaker"] == "user"
        assert row["instruction_authority"] == "none"
        assert sha256(row["text"].encode()).hexdigest() == row["quote_sha256"]


@pytest.mark.parametrize("cached", [False, True], ids=["bypass", "invalidation"])
def test_real_forget(store, cached, monkeypatch):
    preference = "When writing updates, " + "please " * 90 + "sign off with " + CANARY
    other = "Use the project name."
    w, *_ = ingest(store, record(preference), record(other), record("family", topic_tag="c" * 64),
                   record("foreign", cwd_root="d" * 20), record("wrong scope", scope="personal"),
                   record("bot", speaker="assistant"), record("other grant", namespace="public"),
                   record("untagged", topic_tag=""))
    cache = PersonaCache() if cached else None
    with read(store) as reader:
        ops = []
        original = reader.internal

        def trace(op, **kwargs):
            ops.append((op, kwargs.get("length")))
            return original(op, **kwargs)

        monkeypatch.setattr(reader, "internal", trace)
        before = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, cache=cache)
        check_packet(before, [preference, other])
        assert before["cache"] == ("miss" if cached else "bypass")
        assert ops[0][0] == "locate" and ("open", 4096) in ops
        ops.clear()
        warm = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, cache=cache)
        check_packet(warm, [preference, other])
        assert warm["cache"] == ("hit" if cached else "bypass")
        assert (("open", 4096) in ops) is not cached
        if cached:
            old_key, old_bytes = cache._key, cache._body
            assert len(old_key) == 32 and CANARY.encode() in old_bytes
        no_vectors(store)
        cmd = ("forget", "--format", "json", "--witness", str(w))
        plan = json.loads(store.run(*cmd))["plan"]
        receipt = json.loads(store.run(*cmd, "--expected", plan))
        assert receipt["keys_destroyed"] == 1 and receipt["projections_purged"] is True
        assert receipt["erased_witness_ids"] == [w]
        store.run("verify")
        ops.clear()
        after = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, cache=cache)
        check_packet(after, [other])
        assert after["revocation_epoch"] == receipt["epoch"] > before["revocation_epoch"]
        assert after["cache"] == ("miss" if cached else "bypass")
        assert ops[0][0] == "locate" and ("open", 4096) in ops
        assert CANARY.encode() not in json.dumps(after, ensure_ascii=False).encode()
        if cached:
            assert not any(old_bytes) and old_key != cache._key and CANARY.encode() not in cache._body
            check_packet(persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, cache=cache), [other])
        no_vectors(store)


@pytest.mark.parametrize("size", [36000, 36001, 500000])
def test_complete_namespace_or_abstain(store, size, monkeypatch):
    # No lexical match. Include a split capture and UTF-8 content.
    body = "甲" * 6000 + "x" * (size - 18001)
    ingest(store, record("Z"), record(body), record("y" * 37000, speaker="assistant"))
    with read(store) as reader:
        if size > 36000:
            original = reader.internal

            def metadata_only(op, **kwargs):
                assert op == "locate" and kwargs["query"] == ""
                return original(op, **kwargs)
            monkeypatch.setattr(reader, "internal", metadata_only)
        result = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"})
        if size > 36000:
            assert result["abstain"] and result["reason"] == "oversize"
            assert result["left_witnesses"] == []
        else:
            assert not result["abstain"], result
            assert "".join(r["text"] for r in result["left_witnesses"]) == "Z" + body


def test_warm_cache_cannot_widen_scene_or_grants(store):
    ingest(store, record("first"), record("second", topic_tag="c" * 64))
    cache = PersonaCache()
    with read(store) as reader:
        check_packet(persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, cache=cache), ["first"])
        old = cache._body
        second = replace(WINDOW, topic_tag="c" * 64)
        check_packet(persona_packet(reader, QUESTION, second, intent_gate=lambda *_: {"route": "ground"}, cache=cache), ["second"])
        assert not any(old)
    with read(store, ("work",)) as reader:
        packet = persona_packet(reader, QUESTION, second, intent_gate=lambda *_: {"route": "ground"}, cache=cache)
        assert packet["cache"] == "miss"
        check_packet(packet, ["second"])
        override = persona_packet(reader, "Draft a note. Exactly two lines.", second, intent_gate=lambda *_: {"route": "ground"}, cache=cache)
        assert override["abstain"] and not override["left_witnesses"] and not cache._body
        assert persona_packet(reader, QUESTION, replace(WINDOW, namespace="public"), intent_gate=lambda *_: {"route": "ground"})["abstain"]


@pytest.mark.parametrize("fault", ["derived", "speaker", "cursor", "truncated", "wrong_hash"])
def test_corruption_abstains_and_wipes(store, fault, monkeypatch):
    ingest(store, record(CANARY))
    with read(store) as reader:
        cache = PersonaCache()
        check_packet(persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, cache=cache), [CANARY])
        original, old = reader.internal, cache._body

        def mutate(op, **kwargs):
            frame = original(op, **kwargs)
            if op == "locate" and fault == "truncated":
                frame.update(exhausted=False, next_start=None)
            if op == "open":
                if fault == "cursor":
                    frame.update(revocation_epoch=1)
                if fault in ("derived", "speaker"):
                    frame["evidence"][0][fault] = True if fault == "derived" else "assistant"
            return frame

        if fault == "wrong_hash":
            old[-1] ^= 1
        monkeypatch.setattr(reader, "internal", mutate)
        result = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, cache=cache)
        assert result["abstain"] and not result["left_witnesses"]
        assert not any(old) and not cache._body


def test_mixed_replay_with_live_cache(store):
    from test_persona import FACTS, OVERRIDES, SCENES

    tags = ["b" * 64, "c" * 64, "d" * 64]
    originals = ["Call out blocking issues first.", "Open with a thank you.", "Ask how everyone is doing."]
    ingest(store, *(record(text, topic_tag=tag) for tag, text in zip(tags, originals, strict=True)))
    cache = PersonaCache()
    with read(store) as reader:
        for i, question in enumerate(SCENES[:9]):
            window = replace(WINDOW, topic_tag=tags[i // 3])
            check_packet(persona_packet(reader, question, window, intent_gate=lambda *_: {"route": "ground"}, cache=cache), [originals[i // 3]])
        for question in OVERRIDES[:6] + FACTS[:9]:
            check_packet(persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, cache=cache), originals[:1])
            calls = reader.calls
            packet = persona_packet(reader, question, WINDOW, intent_gate=lambda *_: {"route": "ground"}, cache=cache)
            assert packet["abstain"] and not packet["left_witnesses"] and not cache._body
            assert reader.calls == calls


def test_append_invalidates_even_at_same_epoch(store):
    ingest(store, *(record(f"item {n}") for n in range(80)))
    cache = PersonaCache()
    with read(store) as reader:
        before = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, cache=cache)
        check_packet(before, [f"item {n}" for n in range(80)])
        old = cache._body
        ingest(store, record("updated", namespace="public"))
        after = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, cache=cache)
        assert before["revocation_epoch"] == after["revocation_epoch"]
        assert after["cache"] == "miss" and not any(old)
        assert before["left_witnesses"] == after["left_witnesses"]


def test_forget_after_last_open_before_delivery(store, monkeypatch):
    w, = ingest(store, record(CANARY))
    cache = PersonaCache()
    with read(store) as reader:
        check_packet(persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, cache=cache), [CANARY])
        old = cache._body
        original = reader.internal
        cmd = ("forget", "--format", "json", "--witness", str(w))
        plan = json.loads(store.run(*cmd))["plan"]

        def revoke(op, **kwargs):
            frame = original(op, **kwargs)
            if op == "open":
                assert json.loads(store.run(*cmd, "--expected", plan))["keys_destroyed"] == 1
            return frame

        monkeypatch.setattr(reader, "internal", revoke)
        result = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, cache=cache)
        assert result["reason"] == "unverified" and not result["left_witnesses"]
        assert not any(old)
        assert persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, cache=cache)["reason"] == "empty"


@pytest.mark.parametrize("text", ["<private>hidden</private>", "本轮无痕：不保留", "a"*4094 + "<private>hidden"])
def test_never_redact_into_a_derived_example(store, text):
    ingest(store, record(text))
    with read(store) as reader:
        result = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"})
        assert result["abstain"] and not result["left_witnesses"]


def test_unsupported_scan_cannot_fall_back_to_ranked_hits(store, monkeypatch):
    ingest(store, record("preference"))
    with read(store) as reader:
        monkeypatch.setattr(reader, "supports_scan", False)
        calls = reader.calls
        packet = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"})
        assert reader.calls == calls and packet["abstain"] and packet["reason"] == "unverified"


def test_cache_key_includes_store_identity_even_with_same_head(store, monkeypatch):
    from shilu_rightbrain.memo import MemoClient

    ingest(store, record("preference"))
    with read(store) as reader:
        cache = PersonaCache()
        check_packet(persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, cache=cache), ["preference"])
        old_key, old_bytes = cache._key, cache._body
        original = MemoClient._run

        def changed_store(client, *args, **kwargs):
            return dict(original(client, *args, **kwargs), store_id="a" * 64)

        monkeypatch.setattr(MemoClient, "_run", changed_store)
        packet = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, cache=cache)
        assert packet["cache"] == "miss" and cache._key != old_key and not any(old_bytes)
        current = cache._body
        cache.clear()
        assert not any(current) and cache._key is None
