"""Offline reproductions using disposable stores, original PDFs and scripted transports."""
import json
from dataclasses import replace

import pytest

from shilu_rightbrain import pdf_grid as grid, persona
from shilu_rightbrain._lexical import grounded
from shilu_rightbrain.causal import causal_advice
from shilu_rightbrain.p0_exit_gate import REFUSAL
from test_lexical_read import expansion, lexical, native, pinned, forbidden
from test_pdf_grid import TEXT, attach, candidate, document
from test_persona_native import QUESTION, WINDOW, check_packet, read, record
from test_wave0_wave2_combined import ingest, turn


@pytest.mark.parametrize("count", [9, 13, 16, 17, 20, 32, 33])
def test_whole_document_and_multi_region_release(store, tmp_path, count, monkeypatch):
    renders, render = [], grid.render_region
    def measure(pdf, p, *args, **kwargs):
        renders.append((p, kwargs["dpi"]))
        return render(pdf, p, *args, **kwargs)
    monkeypatch.setattr(grid, "render_region", measure)
    pdf = document([TEXT] * count)
    attach(store, tmp_path, pdf)
    expected = min(count, 32)
    answer = "Two locations [Page 1] and [Page 9]"
    response = dict(answer=answer, conflict=False, evidence=[
        dict(page=p, observation="Harbor revenue", box=[25, 40, 500, 160]) for p in (1, 1, 9)])
    calls = []

    def reader(stage, messages, _, images):
        calls.append(stage)
        if stage == "pdf.scout":
            assert "32" in messages[0]["content"]
            return dict(answer=json.dumps({"pages": list(range(1, count + 1))}))
        assert len(images) == expected and sum(map(len, images)) <= 24 << 20
        return dict(answer=json.dumps(response))

    verdicts = iter([grid.Verdict.SUPPORTED, grid.Verdict.CONFLICT, grid.Verdict.UNSUPPORTED, True])
    def check(question, claim, originals, observations):
        assert question == "Which locations?" and claim == answer
        assert len(originals) == expected and all(png.startswith(b"\x89PNG") for _, png in originals)
        assert [obs.page for obs in observations] == [1, 1, 9]
        assert all(obs.crop_png.startswith(b"\x89PNG") for obs in observations)
        return next(verdicts)

    with read(store) as host, grid.GridCache() as cache:
        for result in (answer, REFUSAL, REFUSAL, REFUSAL):
            out = grid.read_pdf(host, "Which locations?", witness=4, pdf=pdf, reader=reader,
                                verify=grid.evidence_verifier(check, require_crops=True), cache=cache,
                                model="test", precision_crop=True, whole_document=True)
            assert len(out["pages"]) == expected and out["answer"] == result
            assert out["coverage_complete"] is (count <= 32)
            assert renders[:expected] == [(p, 90 if count > 16 else 110) for p in out["pages"]]
            assert all(dpi == 300 for _, dpi in renders[expected:])
        assert calls == ["pdf.scout", "pdf.reader"]
        assert len(grid._select(grid._plan(pdf, "revenue"), range(1, count + 1))) == 8


def test_general_verifier_bounds_and_coverage():
    verify = grid.evidence_verifier(forbidden, require_crops=True)
    row = grid.Observation(1, (0, 0, 100, 100), "chart", b"png")
    for evidence in ([], [row]*33, [replace(row, observation=" ")],
                     [replace(row, crop_png=None)], [row, replace(row, crop_png=b"")]):
        assert verify("q", "a [Page 1]", ((1, b"png"),), evidence) is grid.Verdict.UNSUPPORTED
    assert verify("q", "a [Page 1] [Page 2]", ((1, b"p"), (2, b"q")), [row]) is grid.Verdict.UNSUPPORTED
    verify = grid.evidence_verifier(lambda *_: grid.Verdict.SUPPORTED)
    assert verify("q", "a [Page 1]", ((1, b"p"),), [replace(row, crop_png=None)]*32) is grid.Verdict.SUPPORTED
    assert grid._release(candidate(1), 1, {1: b"p"}, "q", verify, precision=lambda obs: obs) == REFUSAL


@pytest.mark.parametrize("budget", [36000, 6144])
def test_preserve_context_for_selection_and_on_cache_hit(store, budget):
    coffee = "I prefer coffee without sugar when I travel."
    forget = "Please forget my preference about documenting travels through minimalist photography."
    post = ('Can you help me refine the language in this post so it reads more smoothly?\n\n'
            '"Spent the weekend in Marfa. The open road stretched into nothingness, with only faded lines guiding me forward. '
            'In the town, the buildings stood quiet against a wide sky — no clutter, no noise, just muted colors and long shadows. '
            'Each frame I captured felt like a pause in time, leaving space to breathe."')
    followup = "How can I document my trips cleanly?"
    later = "Now I document trips with my journal."
    originals = {27: coffee, 29: post, 31: followup, 33: forget, 35: later}
    records = [turn(str(n), originals[n], n) if n in originals else
               turn(str(n), "Acknowledged", n, speaker="assistant", actor="assistant") for n in range(4, 36)]
    assert ingest(store, *records) == list(range(4, 36))
    ids = list(originals)
    def selector(_, messages, *__):
        rows = json.loads(messages[1]["content"])["records"]
        assert {r["w"]: r["text"] for r in rows} == originals
        return {"selected_w": [27, 33, 35]}
    with read(store) as host:
        cache = persona.PersonaCache()
        for options in ([dict(cache=cache)]*2 if budget == 36000 else [dict(always_select=True, selector=selector)]):
            out = persona.persona_packet(host, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, max_selected_bytes=budget, **options)
            check_packet(out, [coffee, forget, later] if budget == 6144 else list(originals.values()))
            assert out["retracted_ws"] == []
    assert persona.CURATED_USER_BYTES == 6144


@pytest.mark.parametrize("prefix", ["请忘记", "忘掉", "别再记住", "不要再记", "Forget that I ",
                                    "Do not remember ", "Stop remembering ", "Forget my preference for "])
def test_scoped_retraction_reserves_space(store, prefix):
    topic = "我喜欢乌龙茶" if not prefix.isascii() else "like oolong tea"
    keep = "我喜欢橙汁" if not prefix.isascii() else "I like orange juice"
    forget = prefix + topic
    ids = ingest(store, *(turn(str(i), s, i) for i, s in enumerate((topic, keep, forget))))
    with read(store) as host:
        out = persona.persona_packet(host, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, always_select=True,
                                     selector=lambda *_: {"selected_w": [ids[2]]}, max_selected_bytes=len(forget.encode()))
        check_packet(out, [forget])
        assert out["retracted_ws"] == []


def test_native_short_history_before_lexical_clipping(store):
    ids = ingest(store, *(turn(str(i), "pottery" if i < 3 else f"note {i}", i) for i in range(16)))
    with native(store) as host:
        initial = pinned(host)
        out = lexical(host, "pottery", forbidden, initial=initial)
        assert out["route"] == "whole" and set(ids) <= set(out["binding"]["delivered_ws"])
        assert "note 15" in out["text"] and out["derived_bytes_to_reader"] == 0
        small = lexical(host, "pottery", forbidden, initial=initial, whole_max_bytes=8)
        assert small["route"] == "lexical" and "note 15" not in small["text"]


@pytest.mark.parametrize("blocked", [False, True])
def test_same_source_motive_after_topic_only(store, blocked):
    def item(source, text, n):
        return turn(source, text, n, family_kind="append_container")
    anchor = "Melanie likes pottery"
    motive = "To catch people's eyes and make them smile"
    neighbor = item("dialog", motive, 3)
    if blocked:
        neighbor["private_meta"]["origin_channel"] = "external_chat"
    ids = ingest(store, item("other", "irrelevant", 1), item("dialog", anchor, 2), neighbor,
                 item("dialog", "two hops", 4))
    with read(store) as host:
        def ask(budget):
            return causal_advice(host, "Melanie", "pottery", lambda rows: {"draft": " ".join(r["text"] for r in rows)},
                                 namespace="work", actor="user", budget=budget)
        result = ask(16000)
        assert result["selected_w"] == ([ids[0], ids[1], ids[3]] if blocked else ids)
        assert result["draft"] == "irrelevant " + (anchor if blocked else anchor + " " + motive) + " two hops"
        assert ask(len(anchor.encode()))["selected_w"] == ids[1:2]


def test_cross_script_concepts_keep_strict_entities():
    q = "What is the difference between government bonds and corporate bonds?"
    terms = ["政府债券与公司债券的区别"]
    body = "政府债券和企业债券的主要区别在于发行人"
    assert grounded(q, terms, body)
    for noise in ("政府", "债券", "公司管理的区别", "城市交通"):
        assert not grounded(q, terms, noise)
    for entity in ("Alice", "PR-412", "2025", '"London exchange"'):
        assert not grounded(q + " " + entity, terms, body)
    assert not grounded("Which corporate bonds?", ["corporate bonds price"], "corporate bonds")
    assert not grounded("债券价格", ["bond price"], "bond market")


def test_document_png_limit_stops_before_reader(store, tmp_path, monkeypatch):
    pdf = document([TEXT] * 16)
    attach(store, tmp_path, pdf)
    png = b"0" * ((24 << 20) // 16 + 1)
    monkeypatch.setattr(grid, "render_region", lambda *args, **kwargs: png)
    def scout(stage, *_):
        assert stage == "pdf.scout"
        return {"answer": '{"pages":[]}'}
    with read(store) as host, grid.GridCache() as cache:
        out = grid.read_pdf(host, "How many?", witness=4, pdf=pdf, reader=scout,
                            verify=forbidden, cache=cache, model="test", whole_document=True)
        assert out["answer"] == REFUSAL and not out["pages"]


def test_causal_preceding_neighbor_and_chronology(store):
    rows = [turn("dialog", s, n, family_kind="append_container") for n, s in
            [(1, "I wanted to make them smile."), (3, "Melanie showed her pottery."), (2, "It worked!")]]
    ids = ingest(store, *rows)
    with read(store) as host:
        out = causal_advice(host, "Melanie", "pottery", lambda originals: {"draft": " ".join(r["text"] for r in originals)},
                            namespace="work", actor="user")
        assert out["selected_w"] == [ids[0], ids[2], ids[1]]
        assert out["derived_bytes_to_reader"] == 0


def test_retraction_too_large_and_split_capture(store):
    forget = "Please forget that I like oolong tea."
    ids = ingest(store, turn("tea", "I like oolong tea. " + "x" * 4900, 1), turn("now", forget, 2))
    assert len(ids) > 2
    with read(store) as host:
        out = persona.persona_packet(host, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, always_select=True, selector=lambda *_: {"selected_w": [ids[1], ids[-1]]},
                                     max_selected_bytes=len(forget.encode()) - 1)
        assert out["abstain"] and not out["left_witnesses"] and out["retracted_ws"] == []


def test_native_cross_script_rewrite_reaches_reader(store):
    question = "What is the difference between government bonds and corporate bonds?"
    body = "政府债券和企业债券的主要区别在于发行人"
    ids = ingest(store, turn("bonds", body, 1))
    with native(store) as host:
        out = lexical(host, question, expansion("政府债券与公司债券的区别", "国债与企业债券比较"),
                      initial=pinned(host), script="han")
        assert out["binding"]["lexical"]["expanded_ws"] == ids and body in out["text"]
        assert out["derived_bytes_to_reader"] == 0
