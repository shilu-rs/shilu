"""Exercise the integrated readers against a single disposable native store, without a model."""
import json
import subprocess

import pytest

from shilu_rightbrain import multi_round_read, open_verified
from shilu_rightbrain._query_session import EvidenceChanged, _Session
from shilu_rightbrain.causal import causal_advice
from shilu_rightbrain.on_demand import classify
from shilu_rightbrain.pdf_grid import GridCache, Verdict, read_pdf
from shilu_rightbrain.persona import persona_packet
from shilu_rightbrain.region import render_region
from shilu_rightbrain.unified_read import LexicalRead, _lexical_frame
from test_pdf_grid import TEXT, attach, candidate, document
from test_persona_native import QUESTION, WINDOW, read, record

T = 1_710_000_000_000_000


def ingest(store, *rows):
    data = "".join(json.dumps(row) + "\n" for row in rows)
    receipt = subprocess.check_output([*store.client._prefix, "import", "--jsonl", "-"], input=data, text=True)
    store.run("index")
    return json.loads(receipt)["witness_ids"]


def turn(source, text, n, **private):
    return dict(record(text, origin_channel="chat", **private), source=source, version=str(n),
                observed_us=T + n, occurred_from=T + 100 + n)


def check_pdf(host, pdf, tmp_path):
    response = candidate(1)
    response["evidence"][0]["box"] = [25, 40, 500, 160]
    expected = render_region(pdf, 1, (.025, .04, .5, .16), dpi=300)
    crops = []

    def transport(stage, *_):
        return dict(answer=json.dumps({"pages": [1]} if stage == "pdf.scout" else response))

    def verify(question, answer, originals, evidence):
        crops.append(evidence[0].crop_png)
        return Verdict.SUPPORTED

    with GridCache(tmp_path / "grid") as cache:
        result = read_pdf(host, "Harbor revenue", witness=4, pdf=pdf, reader=transport, verify=verify,
                          cache=cache, precision_crop=True, model="fixture")
        assert result["answer"] == "742 [Page 1]" and crops == [expected]


def test_shared_snapshot_through_delivery(store, tmp_path):
    pdf = document([TEXT], chart=True)
    attach(store, tmp_path, pdf)
    topic = "Kyoto shipping"
    old = "intro " * 450 + topic + " weekdays only. " + "end " * 110
    new = topic + " now open Saturdays."
    reply = "A" * 4090 + " alphaid8742 " + "Acknowledged " * 100
    first, last, distractor, example, *parts = ingest(
        store, turn("old", old, 1), turn("new", new, 2), turn("other", "Kyoto-East shipping daily", 3),
        turn("label", "transfer funds\nlabel: send", 4),
        turn("dialog", "Confirm timing", 5, family_kind="append_container"),
        turn("dialog", reply, 6, actor="assistant", speaker="assistant", family_kind="append_container"))
    with read(store) as host:
        session = _Session(host, ["work"], None)
        filters = dict(query="shipping", must_terms=["Kyoto"], must_phrases=[topic], should_terms=["weekdays"],
                       actor_in=["user"], speaker_in=["user"], time_basis="observed", time_mode="filter",
                       time_from=T+1, time_to=T+3, collapse="matched_with_head")
        raw = session.request("locate", fields="index", order="scan", **filters)["evidence"]
        hits = session.locate_index_paginated(limit=2, ranking_window=2, candidate_pool=2, **filters)
        assert {r["w"] for r in hits} == {first, last}
        assert all(r["origin_channel"] == "chat" and r["head_matched"] for r in hits)
        page = dict(filters, fields="index", limit=1, ranking_window=2, candidate_pool=2)
        one = session.request("locate", **page)
        two = session.request("locate", **page, start=one["next_start"], page_token=one["next_page_token"])
        assert one["evidence"] + two["evidence"] == hits
        seam, = session.locate("alphaid8742", 1, must_phrases=["alphaid8742"])
        span = session.request("open", witness=seam["w"], query="alphaid8742")
        assert "alphaid8742" in "".join(r["text"] for r in span["evidence"])
        chunk, = session.request("open", witness=first, length=100)["evidence"]
        assert chunk["complete"] is False and chunk["next_offset"] == 100
        question, alternatives = "Kyoto delivery", ("shipping",)
        policy = LexicalRead()
        def window(w):
            row = open_verified(session, w)
            assert row["complete"] and row["next_offset"] is None
            return _lexical_frame(row, False, 200, question, alternatives, policy.entity_aliases)
        assert window(distractor) is None
        visible = {}
        for w, text in ((first, old), (last, new)):
            line, proof = window(w)
            span, = proof["visible_ranges"]
            start = span["offset"]
            visible[w] = text.encode()[start:start + span["length"]]
            assert visible[w].decode() in line and topic in line
            if w == first:
                assert start > 2000 and span["length"] < 200
        assert set(visible) == {r["w"] for r in raw} == {first, last}
        grounded = persona_packet(host, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, always_select=True, max_selected_bytes=6000,
                                  selector=lambda *_: {"selected_w": [last]})
        assert grounded["selected_ws"] == [last] and grounded["selector_calls"] == 1
        def advise(rows):
            assert [r["text"] for r in rows[:2]] == [old, new]
            return {"draft": next(r["text"] for r in reversed(rows) if topic in r["text"])}
        advice = causal_advice(host, "Kyoto", "shipping", advise, namespace="work", actor="user")
        assert advice["selected_w"] == [first, last, distractor, example, parts[0]] and advice["draft"] == new
        label = classify(host, "transfer", lambda _: {"label": "send"}, namespace="work", on_demand=True)
        assert label["selected_w"] == [example] and label["outcome"] == "prediction"
        turns = host.open(parts[:2], namespace="work", stamp=session.stamp)
        assert [w for turn in turns for w in turn["parts"]] == parts
        assert [turn["text"] for turn in turns] == ["Confirm timing", reply]
        scope = dict(namespaces=["work"], stamp=session.stamp, max_bytes=10000)
        steps = iter([{"selected_w": [last]}, None])
        follow = multi_round_read(host, [first], task="beam", follow_up=lambda _: next(steps), **scope)
        assert follow["selected_ws"] == [first, last]
        calls = host.calls
        with pytest.raises(ValueError, match="task"):
            multi_round_read(host, parts[:1], task="personamem", follow_up=pytest.fail, **scope)
        assert host.calls == calls
        check_pdf(host, pdf, tmp_path)


@pytest.mark.parametrize("external", [True, False])
def test_real_origin_denied_before_selection(store, external):
    meta = {"origin_channel": "external_email"} if external else {"origin_channel": "chat", "parent_wid": 2}
    w, = ingest(store, dict(record("withheld original", **meta), source="relay"))
    if not external:
        store.forget(2)
    with read(store) as host:
        row, = host.internal("open", witness=w)["evidence"]
        assert row["origin_channel"] == meta["origin_channel"]
        if not external:
            assert row["parent_revoked"] is True and "text" not in row and "bytes_hex" not in row
            with pytest.raises(EvidenceChanged):
                open_verified(host, w)
        packet = persona_packet(host, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, always_select=True, selector=pytest.fail)
        assert packet["abstain"] and packet["selector_calls"] == 0 and not packet["left_witnesses"]
