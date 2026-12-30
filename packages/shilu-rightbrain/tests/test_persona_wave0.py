"""Regression cases for the global budget, host veto and native quarantine."""
import json
import pytest

from shilu_rightbrain.persona import PersonaCache, persona_packet, route_persona
from test_persona_native import CANARY, QUESTION, WINDOW, check_packet, ingest, read, record


def test_ranked_global_budget_on_half_megabyte(store):
    # Seven full chunks of 21 witnesses, then the tail. Each proposes 6,000 B.
    texts = [str(i).ljust(3000, "x") for i in range(166)] + ["y" * 2000]
    ids = ingest(store, *map(record, texts))
    ranked = [ids[i + 1:i + 2] + ids[i:i + 1] for i in range(0, len(ids), 21)]
    expected = [w for tier in zip(*ranked) for w in tier]
    offered = {}
    def selector(phase, messages, options, images):
        records = json.loads(messages[-1]["content"])["records"]
        offered[phase] = [row["w"] for row in records[:2]][::-1]
        return {"selected_w": offered[phase]}

    with read(store) as reader:
        for budget, kwargs in [(36000, {}), (6000, dict(always_select=True, max_selected_bytes=6000))]:
            offered.clear()
            packet = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, selector=selector, **kwargs)
            assert [offered[f"select.{i}"] for i in range(8)] == ranked
            assert packet["selector_calls"] == 8 and packet["selector_input_bytes"] == 500000
            keep = sorted(expected[:budget // 3000])
            check_packet(packet, [texts[ids.index(w)] for w in keep])
            assert packet["selected_ws"] == keep
            assert sum(row["length"] for row in packet["left_witnesses"]) == budget


@pytest.mark.parametrize("question", [
    "别照着我以前的习惯来，写一段项目介绍", "别照着我以前的习惯来", "不要按我之前的风格，帮我写邮件",
    "别按我上次的语气来写周报", "不用我以前的风格写一封邀请函", "请别再沿用我上次的写法，起草一段介绍",
    "Don't follow my usual style when drafting this letter.",
])
def test_reject_prior_style(question):
    assert route_persona(question) == "override"
    assert route_persona(question, intent_gate=lambda *_: {"route": "ground"}) == "override"


@pytest.mark.parametrize("question", [
    "按上次习惯来帮我写一段周报", "按上次习惯来写周报", "照我上次风格写一段项目介绍",
    "请按照我上次的风格起草一份通知", "照着我之前的习惯写邮件", "按上次习惯来",
])
def test_request_prior_style(question):
    assert route_persona(question, intent_gate=lambda *_: {"route": "ground"}) == "ground"
    assert route_persona(question, intent_gate=lambda *_: {"route": "silent"}) == "silent"


@pytest.mark.parametrize("question", [
    "上次买了多少钱？", "上次什么时候到的？", "上次推荐了哪些书？", "上次的风格是什么？",
    "按上次习惯来写周报，列出上次的精确金额", "按上次风格写邮件，how many parcels arrived?", "按上次习惯来，告诉我上次买了多少钱",
])
def test_history_lookup_stays_closed(question):
    assert route_persona(question) == "fact"


def test_disable_before_host_or_native_read(store):
    ingest(store, record(CANARY))
    cache = PersonaCache()
    def forbidden(*args):
        pytest.fail("disabled read invoked a transport")
    with read(store) as reader:
        check_packet(persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, cache=cache), [CANARY])
        old, calls = cache._body, reader.calls
        for question in (QUESTION, "incognito: write a note", "别照着我以前的习惯来", None):
            packet = persona_packet(reader, question, WINDOW, cache=cache, intent_gate=forbidden,
                                    selector=forbidden, always_select=True, disable_persona=True)
            assert packet["abstain"] and packet["reason"] == "disabled"
            assert packet["selector_calls"] == 0 and not packet["selected_ws"]
            assert reader.calls == calls and not packet["left_witnesses"]
        assert not any(old) and not cache._body


@pytest.mark.parametrize("metadata", [
    *[dict(origin_channel=value) for value in ("external_memory", "external_email", "web_clip",
      "third_party_attachment", "third_party_pdf", "external_chat", " External_Email ", None, ["chat"])],
    *[{name: True} for name in ("revoked", "erased", "head_erased", "unknown_after_erasure",
                                "parent_revoked", "parent_erased")],
    {"parent_revoked": 0}, {"parent_erased": "false"},
])
def test_quarantine_precedes_selector_and_delivery(store, monkeypatch, metadata):
    ingest(store, record(CANARY))
    with read(store) as reader:
        original = reader.internal
        def projected(op, **kwargs):
            frame = original(op, **kwargs)
            if op == "open" and kwargs.get("length") == 4096:
                for row in frame["evidence"]:
                    row.update(metadata)
            return frame
        monkeypatch.setattr(reader, "internal", projected)
        for select in (True, False):
            packet = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, always_select=select,
                                    selector=lambda *_: pytest.fail("sent quarantined evidence"))
            assert packet["abstain"] and not packet["left_witnesses"] and not packet["selector_calls"]
            assert CANARY not in str(packet)


@pytest.mark.parametrize("stage", ["index", "probe", "reopen", "cache"])
def test_quarantine_at_each_boundary(store, monkeypatch, stage):
    ids = ingest(store, record(CANARY))
    cache = PersonaCache()
    with read(store) as reader:
        check_packet(persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, cache=cache), [CANARY])
        old, original = cache._body, reader.internal
        selected = []
        def select(*args):
            selected.append(True)
            return {"selected_w": ids}
        def projected(op, **kwargs):
            frame = original(op, **kwargs)
            if (stage == "index" and op == "locate" or stage in {"probe", "cache"} and kwargs.get("length") == 8
                    or stage == "reopen" and selected):
                for row in frame["evidence"]:
                    if row["w"] == ids[0]:
                        row["parent_revoked"] = True
            return frame
        monkeypatch.setattr(reader, "internal", projected)
        packet = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, selector=select, cache=cache, always_select=stage != "cache")
        assert packet["abstain"] and not packet["left_witnesses"]
        assert len(selected) == int(stage == "reopen")
        assert not any(old) and not cache._body


def test_ranked_skip_and_validation_after_budget_is_full():
    from shilu_rightbrain._coord_select import select_coordinates

    rows = [dict(w=3, text="ab"), dict(w=1, text="一"), dict(w=2, text="cde"), dict(w=4, text="!")]
    def pack(ids):
        return select_coordinates(QUESTION, rows, lambda *_: {"selected_w": ids},
                                  guard=lambda: None, stats={}, budget=6)
    # Oversized next choices do not crowd out a lower-ranked whole witness.
    assert pack([2, 3, 1, 4]) == [2, 3, 4]
    with pytest.raises(ValueError):
        pack([2, 1, 3, 3])
    with pytest.raises(ValueError):
        pack([2, 1, 999])
