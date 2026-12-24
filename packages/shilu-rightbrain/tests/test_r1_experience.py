"""R1. Native assertions stay separate from ordinary conversation and derived digests."""

from types import SimpleNamespace

import pytest
from shilu_rightbrain.conversation import MemoryConversation, feedback, is_explicit_turn
from shilu_rightbrain.explicit import _IMPERATIVE, PROJECT, ExplicitMemory
from shilu_rightbrain.memo import MemoClient
from shilu_rightbrain.signals import SignalEngine
from test_daily_experience import Room


def memory(host, root):
    return ExplicitMemory(host, session_id="one", scope="work", namespace="notes",
                          guard=host.guard, cwd_root=root * 20)


def chat(host, root="a", *, client=None):
    return MemoryConversation(
        client or MemoClient(host.argv[0], host.argv[2], host.argv[4], host.plan.namespaces),
        host, session_id="one", explicit=memory(host, root),
        keys=lambda: [a["key"] for a in host.requests], guard=host.guard, writer=host,
        logical=lambda _, c, ns: host.imports[c.witness - 1][1]["logical_tags"][0],
    )


def say(session, msg):
    return session.turn(msg, session_id="one", owner_direct=True)


@pytest.mark.parametrize("msg", ["改成 16 KB", "改为异步执行", "更正为周五", "把按钮改成蓝色", "更正日期为明天"])
def test_no_implicit_correction_even_with_fresh_target(binary, tmp_path, msg):
    assert not is_explicit_turn(msg)
    host = Room(binary, tmp_path)
    session = chat(host)
    say(session, "记住客户报价按净额算")
    marker = host.coordinates()
    assert say(session, msg) is None
    assert host.coordinates() == marker and len(host.requests) == 1


@pytest.mark.parametrize("msg", ["把刚才那条改为明天", "更正刚才那个为明天", "这条记忆改成明天",
                                  "把那条记忆更正为明天", "第 2 条记忆改成明天", "把记忆里的今天改为明天"])
def test_targeted_edits(msg):
    assert is_explicit_turn(msg)


def test_project_addresses_coexist_and_are_independently_correctable(binary, tmp_path):
    h = Room(binary, tmp_path)
    a, b = chat(h), chat(h, "b")
    local_a = say(a, "记住 仅限本项目：layout=bullets")
    assert local_a["key"] == f"project:{'a'*20}:layout"
    global_row = say(b, "记住 layout=table")
    assert global_row["key"] == "layout"
    assert memory(h, "a").preferences()[0].value == "bullets"
    assert memory(h, "b").preferences()[0].value == "table"
    local_b = say(b, "记住 仅限本项目：layout=paragraphs")
    assert local_b["key"] == f"project:{'b'*20}:layout"
    assert memory(h, "a").preferences()[0].value == "bullets"
    assert memory(h, "b").preferences()[0].value == "paragraphs"
    assert memory(h, "c").preferences()[0].value == "table"
    for session, value in ((a, "bullets"), (b, "paragraphs")):
        items = say(session, "我有哪些偏好")["items"]
        assert {i["text"] for i in items} == {"layout=table", PROJECT + "layout=" + value}
    changed = say(b, "更正第1条为numbered")
    assert changed["key"] == local_b["key"]
    assert h.requests[-1]["expected_head_w"] == local_b["w"]
    assert memory(h, "b").preferences()[0].value == "numbered"
    assert memory(h, "a").preferences()[0].value == "bullets"
    assert memory(h, "c").preferences()[0].value == "table"
    with pytest.raises(ValueError, match="different project"), h.guard():
        memory(h, "b")._resolve(local_a["key"])


@pytest.mark.parametrize("msg", ["记住下周一提交预算表", "记住周五开会", "记住周五下午三点开复盘会",
                                  "记住客户报价按净额算", "请记一下周一复盘", "记下来客户偏好"])
def test_no_space_imperative(msg):
    assert is_explicit_turn(msg) and _IMPERATIVE.fullmatch(msg)


@pytest.mark.parametrize("msg", ["你记住了吗", "记不住这个命令", "记住没有", "记得吗", "记住了", "记住过吗",
                                  "记住着", "记住不清楚", "记住吗", "记住没", "记住不得"])
def test_not_explicit(msg):
    assert not _IMPERATIVE.fullmatch(msg)


@pytest.mark.parametrize("mode", ["revoked", "flagged", "truncated", "empty_page", "foreign", "drift"])
def test_unavailable_memo_does_not_hide_an_independent_live_memo(binary, tmp_path, mode):
    h = Room(binary, tmp_path)
    with h.guard():
        h.import_jsonl([dict(namespace="notes", source="fixture", text="one")])
        h.import_jsonl([dict(namespace="notes", source="second", text="two")])
    items = [dict(memo_id=w, result_kind="summary", text=f"summary-{w}",
                  proof=[dict(w=w, quote_sha256=h.internal("open", witness=w)["evidence"][0]["quote_sha256"])])
             for w in (1, 2)]
    session = chat(h, client=SimpleNamespace(view=lambda **kw: {"items": items}))
    session.explicit = None
    native = h.internal

    def limited(op, **kw):
        frame = native(op, **kw)
        if "witnesses" not in kw:
            return frame
        if mode == "drift":
            frame["cursor"] = "other"
        elif mode == "flagged":
            frame["evidence"][0]["revoked"] = True
        elif mode == "foreign":
            frame["evidence"][0]["namespace"] = "ungranted"
        elif mode == "revoked":
            frame["evidence"] = frame["evidence"][1:]
        elif len(kw["witnesses"]) > 1:
            frame["reason"] = "budget_truncated"
            frame["evidence"] = frame["evidence"][:1 if mode == "truncated" else 0]
        return frame

    h.internal = limited
    if mode == "drift":
        with pytest.raises(ValueError, match="stale"):
            say(session, "记忆列表")
        return
    shown = say(session, "看看我记住了什么")["items"]
    assert [item["w"] for item in shown] == ([2] if mode in ("revoked", "flagged", "foreign") else [2, 1])
    assert shown[0]["number"] == 1


def test_restore_clears_passive_and_permanent_feedback(tmp_path):
    engine = SignalEngine(tmp_path / "feedback")
    for now in (100, 200):
        feedback(engine, "先跳过", ["handoff"], now_us=now)
    feedback(engine, "别推承诺", ["commitment"], now_us=201)
    assert engine.status(now_us=202) == dict(muted=["commitment"], backed_off=["handoff"])
    feedback(engine, "恢复提醒", [], now_us=203)
    assert engine.status(now_us=204) == dict(muted=[], backed_off=[])
    feedback(engine, "先跳过", ["handoff"], now_us=205)
    assert engine.status(now_us=206)["backed_off"] == []


def test_weekly_only_includes_verified_active_curated_sources(store):
    import json

    from shilu_rightbrain.config import RightBrainConfig
    from shilu_rightbrain.daily import daily_read
    from test_query_navigation import Host

    host = Host(store)
    host.plan = SimpleNamespace(namespaces=store.client.namespaces)
    host.binary, host.db, host.trust = store.binary, store.db, store.trust

    def coords():
        frame = host.internal("open", witness=0)
        return dict(prefix_root=frame["cursor"], revocation_epoch=frame["revocation_epoch"],
                    searchable_s=frame["searchable_s"])

    host.coordinates = coords
    source, = host.internal("open", witness=2)["evidence"]
    head = SimpleNamespace(w=2, digest=source["quote_sha256"])
    for i, raw in enumerate(['{', '["incomplete"]', '{"granularity":"week","granularity":"week"}',
                             json.dumps(dict(granularity="week", summary="Verified weekly note"))], 1):
        store.client.seal(str(i) * 64, "episode_rollup", [2], raw)

    def read(active):
        return daily_read(host, "weekly", config=RightBrainConfig(), scope="work", waterline="fixture",
                          memo=store.client, curated="work", active_curated=lambda: active)

    assert not read([])["weekly"]
    result = read([("key", head, source["text"])])
    assert [w["text"] for w in result["weekly"]] == ["Verified weekly note"]
    assert result["weekly"][0]["proof"][0]["quote_sha256"] == head.digest
