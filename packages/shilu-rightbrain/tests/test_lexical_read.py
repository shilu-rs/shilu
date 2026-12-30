"""Paired B0/expanded reads. No network, model credentials or persistent stores."""
import json
import shutil
import sqlite3
import sys
import time
from contextlib import closing
from pathlib import Path

import pytest

from test_agentic import seed
from test_evidence_boundary import ingest, restored_store
from test_unified_read import Track, read
from shilu_rightbrain._query_session import EvidenceChanged
from shilu_rightbrain.native_reader import NativeReader
from shilu_rightbrain.unified_read import LexicalRead


class Ranked(Track):
    supports_scan = False  # This synthetic peer implements only relevance ordering.
    def __init__(self, *texts, hits):
        super().__init__(*texts)
        self.hits = hits

    def internal(self, op, **kw):
        if op == "open":
            if "witnesses" in kw:
                self.log.append((op, kw))
                return dict(cursor="root", revocation_epoch=self.epoch, searchable_s=99,
                            evidence=[self.row(w, op, 0, kw["length"]) for w in kw["witnesses"]])
            return super().internal(op, **kw)
        self.log.append((op, kw))
        assert kw.get("order", "relevance") == "relevance" and kw["fields"] == "index"
        ids = self.hits.get(kw["query"], [])
        return dict(cursor="root", revocation_epoch=self.epoch, searchable_s=99,
                    evidence=[self.row(w, op) for w in ids[:kw["limit"]]])


def expansion(*queries):
    def call(phase, messages, options, images):
        assert phase == "expand" and not images and not options.get("tools")
        assert len(messages) == 2 and messages[1]["role"] == "user"
        return dict(answer=json.dumps({"queries": list(queries)}))
    return call


def forbidden(*args):
    pytest.fail("unexpected model call")


def lexical(host, question, expand=None, *, script=None, **kw):
    return read(host, question=question, initial=kw.pop("initial", seed()),
                lexical=LexicalRead(expand=expand, corpus_script=script, entity_aliases=kw.pop("entity_aliases", ())), **kw)


@pytest.mark.parametrize("question,term,script", [
    ("launch site", "发射 场地", "han"),
    ("发射场地", "launch site", "latin"),
])
def test_cross_script_even_above_threshold(question, term, script):
    host = Ranked(term, "other", "third", hits={question: [3, 2], term: [1, 3]})
    out = lexical(host, question, expansion(term, term, question), script=script, entity_aliases=(("launch site", "发射场地"),))
    assert out["binding"]["delivered_ws"] == [3, 2, 1]
    assert out["binding"]["lexical"]["gate"] == "script_mismatch"
    assert [kw["query"] for op, kw in host.log if op == "locate"] == [question, term]


def test_high_hit_exact_bypasses_expansion_and_deep_only_appends():
    host = Ranked("launch first", "launch second", "deployment", hits={"launch": [2, 1], "deployment": [3, 1]})
    b0 = lexical(host, "launch")
    gated = lexical(host, "launch", forbidden)
    assert gated["text"] == b0["text"] and gated["binding"]["delivered_ws"] == [2, 1]
    assert gated["latency_ms"]["expansion"] == 0
    deep = lexical(host, "launch", expansion("deployment"), mode="deep")
    assert deep["binding"]["lexical"]["gate"] == "deep"
    assert deep["text"].startswith(b0["text"] + "\n")
    assert deep["binding"]["delivered_ws"] == [2, 1, 3]


def test_synonym_low_hit_time_and_reader_visible_ranges():
    host = Ranked("launch", "deployment " + "你" * 2200 + " tail",
                  hits={"launch": [1], "deployment": [2]})
    def delayed(*args):
        time.sleep(.012)
        return expansion("deployment")(*args)

    def reader(phase, messages, *_):
        assert "tail" in messages[1]["content"][1]["text"]
        return dict(answer="tail")

    out = lexical(host, "launch", delayed, reader=reader)
    receipt, times = out["binding"], out["latency_ms"]
    assert receipt["lexical"]["gate"] == "low_hits"
    assert receipt["packet_bytes"] == len(out["text"].encode()) <= 16000
    assert receipt["lexical"]["packed_original_bytes"] == sum(len(s.encode()) for s in host.rows.values())
    assert receipt["lexical"]["truncated_ws"] == []
    assert receipt["lexical"]["continuations"] > 0
    assert times["expansion"] >= 10
    assert all(times[k] > 0 for k in ("locate", "open", "packing", "reader"))
    assert times["total"] >= sum(v for k, v in times.items() if k != "total")


def test_exact_budget_cannot_be_diluted_or_reordered():
    host = Ranked("launch " + "汉" * 6000, "launch " + "a" * 17000, "deployment",
                  hits={"launch": [2, 1], "deployment": [3]})
    b0 = lexical(host, "launch")
    out = lexical(host, "launch", expansion("deployment"), mode="deep")
    assert out["text"] == b0["text"] and len(out["text"].encode()) <= 16000
    assert out["binding"]["lexical"]["truncated_ws"] == [2, 1]
    assert out["binding"]["lexical"]["truncation_rate"] == 1
    assert out["binding"]["delivered_ws"] == [2, 1]


@pytest.mark.parametrize("answer", ['not json', '{"queries":["deployment"],"queries":[]}',
                                    '{"queries":["deployment",1]}', '{"queries":["deployment"],"answer":"fake"}',
                                    json.dumps(dict(queries=["x" * 513])), json.dumps(dict(queries=["deployment"] * 8))])
def test_invalid_expansion_never_reaches_locate_or_reader(answer):
    host = Ranked("deployment", hits={"deployment": [1]})
    out = lexical(host, "launch", lambda *_: dict(answer=answer), reader=forbidden)
    assert out["answer"] == "Not answerable" and not out["text"]
    assert not any(kw.get("query") == "deployment" for _, kw in host.log)


def test_partial_match_private_and_future_are_not_supplements():
    host = Ranked("red", "<private>red kite</private>", "red kite",
                  hits={"red kite": [1, 2, 3]})
    out = lexical(host, "红色风筝", expansion("red kite"), valid_at=1700000000000002,
                  known_at=44, reader=forbidden)
    assert not out["text"] and not out["binding"]["proof"]
    assert all(kw["known_at"] == 44 and kw["valid_at"] == 1700000000000002 for _, kw in host.log)


def test_revocation_during_expansion_and_bad_continuation():
    host = Ranked("deployment " + "x" * 5400, hits={"deployment": [1]})
    def revoke(*args):
        host.epoch += 1
        return expansion("deployment")(*args)
    with pytest.raises(EvidenceChanged):
        lexical(host, "launch", revoke, reader=forbidden)
    host.epoch = 2
    def corrupt(op, frame):
        if op == "open" and frame["evidence"][0]["offset"]:
            frame["evidence"][0]["range_sha256"] = "0" * 64
    host.mutate = corrupt
    with pytest.raises(EvidenceChanged, match="range"):
        lexical(host, "launch", expansion("deployment"), reader=forbidden)


def pinned(host):
    frame = host.internal("locate", query="synthetic", fields="index", kind=1)
    return dict(seed(), snapshot=[frame[k] for k in ("cursor", "revocation_epoch", "searchable_s")])


def native(store):
    return NativeReader(store.binary, store.db, store.trust, ["work"])


@pytest.mark.parametrize("page_limit", [1024, 4096])
def test_native_cross_lingual_pagination_and_zero_vectors(store, tmp_path, page_limit):
    class PagedReader(NativeReader):
        def internal(self, tool, **args):
            assert tool in {"locate", "open"} and "vector" not in args
            if tool == "open":
                args["length"] = min(args["length"], page_limit)
            return super().internal(tool, **args)

    raw = "发射场地 " + "星" * 1000 + " north gate"
    w = ingest(store, "long", raw)
    calls = []
    def audit(frame, event, arg):
        if event == "call" and (frame.f_code.co_name in {"embed", "embed_query", "encode_vector", "vectorize"}
                                or frame.f_globals.get("__name__", "").split(".")[0] in
                                {"sentence_transformers", "transformers", "fastembed", "onnxruntime"}):
            calls.append(frame.f_code.co_name)

    previous = sys.getprofile()
    with PagedReader(store.binary, store.db, store.trust, ["work"]) as host:
        initial = pinned(host)
        try:
            sys.setprofile(audit)
            out = lexical(host, "launch site", expansion("发射 场地"), initial=initial)
        finally:
            sys.setprofile(previous)
    assert calls == []
    assert out["binding"]["delivered_ws"] == [w] and raw in out["text"]
    info = out["binding"]["lexical"]
    assert info["continuations"] == (len(raw.encode()) - 1) // page_limit
    assert info["packed_original_bytes"] == len(raw.encode())
    assert info["truncation_rate"] == 0
    databases = list(tmp_path.rglob("*.db"))
    assert store.db in databases and any(p.name == "read.db" for p in databases)
    for path in databases:
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            assert not db.execute("SELECT name FROM sqlite_master WHERE type='table' AND "
                              "(lower(name) LIKE '%vec%' OR lower(name) LIKE '%embed%' OR lower(sql) LIKE '%using vec%')").fetchall()
    assert not list(tmp_path.rglob("*.vec"))


def test_native_unanswerable_false_memory_rate_paired(store):
    # HaluMem-style invented attributes and BEAM-style absent events, with real distractors.
    ingest(store, "near", "crimson luggage, emerald bicycle, flight 711, hotel 18")
    cases = [("What was my saffron suitcase?", "saffron luggage"),
             ("Where is my violet bike?", "violet bicycle"),
             ("Where did airliner 712 land?", "flight 711"),
             ("Who booked inn 19?", "hotel 18"),
             ('Who shipped "opal"?', "crimson luggage"),
             ("What was my lavender bike?", "bicycle"),
             ("Where is my amber suitcase?", "crimson luggage")]
    with native(store) as host:
        initial = pinned(host)
        for question, variant in cases:
            b0 = lexical(host, question, initial=initial, reader=forbidden)
            out = lexical(host, question, expansion(variant), initial=initial, reader=forbidden)
            assert not out["text"] and out["answer"] == b0["answer"] == "Not answerable"
            assert out["binding"]["lexical"]["gate"] == "low_hits"


def test_native_forget_during_reader_and_snapshot_rollback(store, tmp_path):
    w = ingest(store, "alias", "deployment is Friday")
    backup = shutil.copy(store.db, tmp_path / "prior.db")
    generated = []
    def revoke(phase, messages, *_):
        assert "Friday" in messages[1]["content"][1]["text"]
        generated.append(phase)
        store.forget(w)
        return dict(answer="Friday")

    with native(store) as host:
        old = pinned(host)
        with pytest.raises(EvidenceChanged):
            lexical(host, "launch", expansion("deployment"), initial=old, reader=revoke)
        assert generated
        with pytest.raises(EvidenceChanged):
            lexical(host, "launch", expansion("deployment"), initial=old, reader=forbidden)
        for pin in ({}, {"known_at": old["snapshot"][2]}, {"cursor": old["snapshot"][0]}):
            for op, args in [("open", dict(witness=w)), ("locate", dict(query="deployment"))]:
                assert not host.internal(op, **args, **pin)["evidence"]
        current = pinned(host)
        out = lexical(host, "launch", expansion("deployment"), initial=current, reader=forbidden)
        assert out["answer"] == "Not answerable" and "Friday" not in str(out)
    restored = restored_store(store, backup, tmp_path / "rollback")
    with pytest.raises(EvidenceChanged):
        with native(restored) as host:
            lexical(host, "launch", expansion("deployment"), initial=old, reader=forbidden)


def test_native_pending_answer_canceled_at_publication(store):
    from dataclasses import replace
    from test_p0_exit_gate import bindings, QUOTE

    w = ingest(store, "pending", "deployment is Friday")
    pending = []

    def issue(answer, receipt):
        span, = receipt["proof"][f"w{w}"]["visible_ranges"]
        pending.append(answer)
        store.forget(w)
        return bindings(answer, replace(QUOTE, w=w, **span))

    with native(store) as host:
        with pytest.raises(EvidenceChanged):
            lexical(host, "launch", expansion("deployment"), initial=pinned(host),
                    reader=lambda *_: dict(answer="Friday"), exit_bindings=issue)
    assert pending == ["Friday"]


def test_native_monolingual_b0_ranking_and_mcp_quicksearch_isolation(store, monkeypatch):
    import shilu_rightbrain.unified_read as engine

    ui = Path(__file__).resolve().parents[2] / "shilu-ui" / "src"
    monkeypatch.syspath_prepend(str(ui))
    from shilu_ui import server

    monkeypatch.setattr(server, "generate", forbidden)
    monkeypatch.setattr(engine, "variants", forbidden)
    monkeypatch.setattr(engine, "_lexical_packet", forbidden)
    first = ingest(store, "one", "launch early")
    second = ingest(store, "two", "launch later")
    with native(store) as host:
        for query in ("launch", "absent", "发射"):
            hits = host.internal("locate", query=query, fields="index", kind=1)["evidence"]
            if query == "launch":
                order = [row["w"] for row in hits]
                assert set(order) == {first, second}
            api = server.Projection([store.binary, "--db", store.db, "--trust", store.trust], ["work"])
            assert bool(api.timeline(query=query)["items"]) == bool(hits)
        original = pinned(host)
        assert read(host, initial=original)["route"] == "whole"
        monkeypatch.undo()
        out = lexical(host, "launch", forbidden, initial=original)
        assert set(order) <= set(out["binding"]["delivered_ws"])
        assert out["binding"]["lexical"]["gate"] == "whole"


def test_transport_timeout_preserves_b0_and_programming_errors_propagate():
    host = Ranked("launch", hits={"launch": [1]})
    def timeout(*_):
        raise TimeoutError
    def bug(*_):
        raise AssertionError("transport failure")
    assert lexical(host, "launch", timeout)["text"] == lexical(host, "launch")["text"]
    with pytest.raises(AssertionError, match="transport failure"):
        lexical(host, "launch", bug)


def test_native_unanswerable_with_shared_b0_distractor(store):
    ingest(store, "shared", "flight 711 departed early, hotel 18 is vacant")
    ingest(store, "other", "airliner 711 arrived Monday, inn 18 closed")
    cases = [("Where did flight 712 land?", "airliner 711"), ("Who booked hotel 19?", "inn 18")]
    with native(store) as host:
        initial = pinned(host)
        for question, variant in cases:
            def answer(phase, messages, *_):
                packet = messages[1]["content"][1]["text"]
                assert "departed early" in packet
                return dict(answer="Monday" if "arrived Monday" in packet else "Not answerable")
            complete = lexical(host, question, forbidden, initial=initial)
            assert complete["route"] == "whole" and "arrived Monday" in complete["text"]
            outputs = [lexical(host, question, fn, initial=initial, reader=answer, whole_max_bytes=0)
                       for fn in (None, expansion(variant))]
            assert outputs[0]["text"] == outputs[1]["text"]
            assert all(out["answer"] == "Not answerable" for out in outputs)


def test_64k_original_at_default_page_size_verifies_last_page_before_clipping():
    class Capped(Ranked):
        def internal(self, op, **kw):
            if op == "open":
                kw["length"] = min(kw["length"], 1024)
            return super().internal(op, **kw)

    host = Capped("launch" + "x" * (65536 - 6), hits={"launch": [1]})
    out = lexical(host, "launch", forbidden)
    assert out["binding"]["lexical"]["continuations"] == 63
    assert out["binding"]["lexical"]["truncated_ws"] == [1]
    assert len(out["text"].encode()) == 16000


def test_supplement_window_brings_tail_match_into_visible_proof():
    host = Ranked("launch " + "a" * 12000, "x" * 6000 + " deployment",
                  hits={"launch": [1], "deployment": [2]})
    out = lexical(host, "launch", expansion("deployment"))
    assert out["binding"]["delivered_ws"] == [1, 2]
    assert out["binding"]["lexical"]["expanded_ws"] == [2]
    assert "deployment" in verified_body_bytes(host.rows[2], out, 2)


def verified_body_bytes(body, out, w):
    from hashlib import sha256
    span, = out["binding"]["proof"][f"w{w}"]["visible_ranges"]
    start, length = span["offset"], span["length"]
    raw = body.encode()[start:start + length]
    assert start > 0 and len(raw) == length
    assert sha256(raw).hexdigest() == span["range_sha256"]
    line = next(s for s in out["text"].splitlines() if f" w={w} " in s)
    assert json.loads(line.split("data=", 1)[1]).endswith(raw.decode())
    return raw.decode()


@pytest.mark.parametrize("audience", ["standard", "decision"])
def test_five_tail_hits_preserve_order_and_byte_proofs(audience):
    order = [5, 2, 4, 3, 1]
    question = "launch schedule"
    originals = [("🚀汉字\n\"<" * 750 + f" {i} Launch schedule approved " + "尾" * 650)
                 for i in range(1, 6)]
    host = Ranked(*originals, hits={question: order})
    b0 = lexical(host, question, audience=audience)
    out = lexical(host, question, forbidden, audience=audience)
    assert out["text"] == b0["text"]
    assert out["binding"]["delivered_ws"] == order
    assert out["binding"]["packet_bytes"] == len(out["text"].encode()) <= 16000
    for w in order:
        visible = verified_body_bytes(host.rows[w], out, w)
        assert f"{w} Launch schedule approved" in visible
        assert len(visible.split("Launch")[0].encode()) > 500
        assert len(visible.split("schedule")[1].encode()) > 500


def test_match_after_private_gap_stays_inside_one_original_interval():
    host = Ranked("公开" * 3000 + "\nsecret: redacted\n" + "水" * 500 + "咖啡机价格 380",
                  hits={"咖啡机价格": [1]})
    out = lexical(host, "咖啡机价格")
    assert "redacted" not in out["text"]
    assert "咖啡机价格 380" in verified_body_bytes(host.rows[1], out, 1)


@pytest.mark.parametrize("question,variant,body", [
    ("Alice salary", "Bob salary", "Bob salary"),
    ("Alice salary", "salary", "Malice salary"),
    ("Alice promotion", "张三晋升", "张三晋升"),
    ("Tokyo hotels", "hotels", "Kyoto hotels"),
    ("Alice and Bob salary", "Alice salary", "Alice salary"),
    ("Q3 revenue", "revenue", "Q4 revenue 3"),
    ("PR-42 status", "status", "SKU-42 status"),
    ("SKU-100 price", "price", "XSKU-100 price"),
    ("sku-100 price", "price", "sku-100-B price"),
    ('"red kite" launch', "launch", "red kites launch"),
    ("flight 712", "flight", "flight 7120"),
])
def test_grounding_requires_all_identity_anchors(question, variant, body):
    from shilu_rightbrain._lexical import grounded
    assert not grounded(question, [variant], body)
    out = lexical(Ranked(body, hits={variant: [1]}), question, expansion(variant), reader=forbidden)
    assert out["answer"] == "Not answerable" and not out["text"]


@pytest.mark.parametrize("question,variant,body", [
    ("Alice promotion", "Alice 晋升", "Alice 晋升成功"),
    ("When was Alice promoted?", "Alice 晋升", "Alice 于周一晋升"),
    ("咖啡机价格", "espresso machine price", "espresso machine price is 50"),
    ("Tokyo Q3", "Tokyo Q3", "Tokyo Q3 figures"),
    ("SKU-100 price", "SKU-100 价格", "SKU-100 价格已更新"),
])
def test_grounding_keeps_faithful_matches(question, variant, body):
    from shilu_rightbrain._lexical import grounded
    assert grounded(question, [variant], body, entity_aliases=(("espresso machine", "咖啡机"),))


def test_translated_names_must_be_host_bound_and_present_in_the_same_variant():
    from shilu_rightbrain._lexical import grounded
    aliases = (("Alice", "爱丽丝"),)
    assert grounded("Alice promotion", ["爱丽丝晋升"], "爱丽丝晋升", entity_aliases=aliases)
    assert not grounded("Alice promotion", ["张三晋升"], "张三晋升", entity_aliases=aliases)
    assert not grounded("Alice promotion", ["张三晋升", "爱丽丝薪资"], "爱丽丝和张三晋升", entity_aliases=aliases)
    host = Ranked("爱丽丝晋升", hits={"爱丽丝晋升": [1]})
    out = read(host, question="Alice promotion", initial=seed(),
               lexical=LexicalRead(expansion("爱丽丝晋升"), entity_aliases=aliases))
    assert out["binding"]["lexical"]["expanded_ws"] == [1]


def test_wrong_name_substring_cannot_steal_the_actual_match_window():
    raw = "Malice salary " + "x" * 20000 + " Alice salary updated"
    out = lexical(Ranked(raw, hits={"salary": [1]}), "Alice pay", expansion("salary"))
    assert out["binding"]["delivered_ws"] == [1]
    assert "Alice salary updated" in out["text"] and "Malice" not in out["text"]


@pytest.mark.parametrize("gap", ["\nsecret: hidden\n", "x" * 18000])
def test_name_and_concept_must_share_the_delivered_interval(gap):
    host = Ranked("Alice " + gap + " salary", hits={"salary": [1]})
    out = lexical(host, "Alice pay", expansion("salary"), reader=forbidden)
    assert not out["binding"]["proof"] and out["answer"] == "Not answerable"


def test_native_five_tail_hits_with_authentic_byte_windows(store):
    originals = {}
    for i in range(5):
        body = "字" * 1300 + f" tailmatch result {i}"
        originals[ingest(store, f"doc-{i}", body)] = body
    with native(store) as host:
        out = read(host, question="tailmatch", lexical=LexicalRead(expand=forbidden, max_bytes=16_000), initial=pinned(host))
    assert len(out["text"].encode()) <= 16000
    assert set(out["binding"]["delivered_ws"]) == set(originals)
    for w, body in originals.items():
        assert verified_body_bytes(body, out, w).endswith(body[-18:])
