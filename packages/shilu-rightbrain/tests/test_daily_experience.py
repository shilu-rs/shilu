"""Offline tests for owner-directed turns, actual native proofs and budget persistence."""

import json
from contextlib import contextmanager, nullcontext
from types import SimpleNamespace

import pytest
from shilu_rightbrain.config import RightBrainConfig
from shilu_rightbrain.conversation import MemoryConversation, feedback, is_explicit_turn
from shilu_rightbrain.daily import daily_read
from shilu_rightbrain.explicit import PROJECT, ExplicitMemory
from shilu_rightbrain.memo import MemoClient
from shilu_rightbrain.operators import YieldRun
from shilu_rightbrain.scheduler import (
    PersistentHttpBudget,
    _advance_cursor,
    seal_tick,
    settings,
)
from shilu_rightbrain.signals import SignalEngine
from shilu_rightbrain.turn_zero import requests_reference
from test_explicit import Host, say, session
from test_query_navigation import Host as Native


@pytest.mark.parametrize("quote", ['"English"', "it's a book", "“中文”", "‘短句’", "「状态」", "『示例书』", "《书名》"])
def test_quotes_are_content(binary, tmp_path, quote):
    h = Host(binary, tmp_path)
    result = say(session(h), "记住 我在读" + quote)
    assert result["action"] == "remember"
    assert quote in result["echo"]


@pytest.mark.parametrize("body", ["他说这段话", "例如你好", "引用：文字", "这是问题吗", "取消记住", "别记这段",
                                   "有问题？", "private key: example", "<private>hidden", "如果这样", "a" * 1025])
def test_refusal_never_echoes_input(body):
    m = ExplicitMemory(None, session_id="test", scope="work", namespace="notes", guard=nullcontext)
    rejection = say(m, "记住 " + body)
    assert rejection["action"] == "rejected" and rejection["reason"]
    assert len(rejection["echo"].splitlines()) == 1 and body not in rejection["echo"]


class Room(Host):
    plan = SimpleNamespace(namespaces=("notes",))

    @contextmanager
    def guard(self):
        with super().guard() as check:
            yield check

    def internal(self, *args, **kwargs):
        if self.locked:
            return super().internal(*args, **kwargs)
        with self.guard():
            return super().internal(*args, **kwargs)

    def coordinates(self):
        return {"prefix_root": self.internal("open", witness=0)["cursor"]}


def test_native_session_end_to_end(binary, tmp_path):
    host = Room(binary, tmp_path)
    client = MemoClient(binary, host.argv[2], host.argv[4], host.plan.namespaces)

    def memory(root):
        return ExplicitMemory(host, session_id="one", scope="work", namespace="notes",
                              guard=host.guard, cwd_root=root * 20)

    state = {}

    def turn(msg, root="a"):
        chat = MemoryConversation(
            client, host, session_id="one", explicit=memory(root), state=state,
            keys=lambda: list(dict.fromkeys(a["key"] for a in host.requests)),
            guard=host.guard, writer=host,
            logical=lambda _, c, ns: host.imports[c.witness-1][1]["logical_tags"][0],
        )
        return chat.turn(msg, session_id="one", owner_direct=True)

    first = turn("记住 我在读《春天》")
    assert turn("查看记忆列表")["items"][0]["w"] == first["w"]
    second = turn("更正第1条为我在读《夏天》，只在本项目生效")
    assert second["action"] == "supersede" and second["key"] == first["key"]
    assert host.requests[-1]["expected_head_w"] == first["w"]
    assert host.requests[-1]["expected_sha256"] == first["quote_sha256"]
    assert not turn("记忆列表", "b")["items"]
    assert turn("本轮例外，改成临时内容")["action"] == "override"
    assert len(host.requests) == 2
    assert turn("记忆列表")["items"][0]["text"] == PROJECT + "我在读《夏天》"
    assert "夏天" not in str(state)
    preview = turn("删除第1条")
    assert preview["targets"] == 1 and len(preview["plan_hash"]) == 64 and not host.erases[-1][1]
    assert turn("确认删除")["action"] == "forgotten"
    assert turn("确认删除")["action"] == "delete_aborted"
    with host.guard():
        host.run("index", "--rebuild")
        host.run("verify")
    assert not turn("记忆列表")["items"]


def test_correct_preference_is_project_bound(binary, tmp_path):
    h = Host(binary, tmp_path)
    def scoped(root):
        return ExplicitMemory(h, session_id="one", scope="work", namespace="notes",
                              guard=h.guard, cwd_root=root * 20)
    m = scoped("a")
    say(m, "记住 layout=table")
    key, head, _ = m._last
    m.correct(key, head, PROJECT + "bullets", owner_direct=True)
    assert scoped("a").preferences()[0].value == "bullets"
    assert scoped("b").preferences()[0].value == "table"
    local_key, local_head, _ = m._last
    assert local_key == f"project:{'a' * 20}:layout"
    m.correct(local_key, local_head, "numbered", owner_direct=True)
    assert scoped("a").preferences()[0].value == "numbered"
    assert scoped("b").preferences()[0].value == "table"
    with pytest.raises(ValueError, match="stale"):
        m.correct(local_key, local_head, "layout=table", owner_direct=True)


@pytest.mark.parametrize("text", ["按我平时风格写周报", "照我惯用格式整理这个方案",
                                  "follow my usual style to write a note"])
def test_compound_is_one_turn_only(text):
    assert requests_reference(text) and is_explicit_turn(text)
    assert not requests_reference(text, avoid=True)
    for rest in ("，用JSON输出", "，只用表格", "，保持客观中立", "，严格按事实不要带个人风格", " but be neutral"):
        assert not requests_reference(text + rest)
    assert not requests_reference("不要按我平时风格")


def test_skip_once_and_explicit_restore(tmp_path):
    engine = SignalEngine(tmp_path / "feedback")
    for now in (100, 200):
        assert feedback(engine, "这次先跳过", ["handoff"], now_us=now)["action"] == "skip_once"
    assert engine.status(now_us=300) == dict(muted=[], backed_off=["handoff"])
    feedback(engine, "别推交接", ["handoff"], now_us=400)
    assert engine.status()["muted"] == ["handoff"]
    feedback(engine, "恢复交接", [], now_us=500)
    assert not engine.status()["muted"]
    with pytest.raises(ValueError):
        engine.unmute("unknown", now_us=600)


def test_daily_rollup_and_engineering_lane(store):
    host = Native(store)
    host.plan = SimpleNamespace(namespaces=store.client.namespaces)
    host.binary, host.db, host.trust = store.binary, store.db, store.trust

    def coords():
        result = host.internal("open", witness=0)
        return dict(prefix_root=result["cursor"], revocation_epoch=result["revocation_epoch"],
                    searchable_s=result["searchable_s"])

    host.coordinates = coords
    store.run("clip", "Orion testing git diff", "--namespace", "work", "--source", "code")
    store.run("clip", "Orion delivery", "--namespace", "public", "--source", "order")
    store.client.seal("b" * 64, "episode_rollup", [5],
                      json.dumps(dict(summary="Orion order delivered", granularity="week")))
    def read(query, **kwargs):
        return daily_read(host, query, config=RightBrainConfig(), scope="work",
                          waterline="fixture", dialogue=("work",), memo=store.client, **kwargs)

    brief = read("Orion weekly")
    assert brief["weekly"][0]["proof"][0]["w"] == 5
    assert "Orion order delivered" in brief["text"] and "git diff" not in brief["text"]
    assert brief["derived"] and brief["instruction_authority"] == "none"
    assert all(k in brief["text"] for k in ("结论", "原件依据", "适用边界/水位", "未确认项", "下一步", "quote_sha256="))
    assert "git diff" in read("Orion git")["text"]
    assert "git diff" in read("Orion", isolate_meta=False)["text"]


def test_tick_fast_exit_and_persistent_request_budget(tmp_path):
    class Store:
        data = None
        lock = staticmethod(nullcontext)
        def load(self):
            return self.data
        def save(self, data):
            self.data = data.copy()

    store = Store()
    def budget():
        return PersistentHttpBudget(store, max_requests=1, window_seconds=60,
                                    capacity=2, refill_per_second=1, clock_us=lambda: 100)

    budget().acquire(busy=lambda: False, window_open=lambda: True)
    with pytest.raises(YieldRun):
        budget().acquire(busy=lambda: False, window_open=lambda: True)
    assert budget().remaining() == (0, 1)
    store.data = {}
    with pytest.raises(ValueError):
        budget().remaining()

    def forbidden(*a, **kwargs):
        pytest.fail("zero delta must not call provider or write")
    (tmp_path / "memo.db").touch()
    (tmp_path / "canonical.db.read").mkdir()
    (tmp_path / "canonical.db.read/ephemeral.db").touch()
    host = SimpleNamespace(coordinates=lambda: dict(revocation_epoch=1))
    binding = SimpleNamespace(root=tmp_path, host=lambda: host, namespaces=("work",))
    result = seal_tick(binding, config=RightBrainConfig(), cfg=settings({}), workspace=tmp_path,
                       pending=lambda *a, **k: [], weekly=forbidden, store=store,
                       load_cursor=lambda _: dict(last_witness_w=3, revocation_epoch=1),
                       save_cursor=forbidden, reindex=forbidden, make_runner=forbidden, foreground_busy=forbidden)
    assert result["memo_status"] == "zero_delta" and result["http_calls"] == 0
    assert _advance_cursor([1, 2, 3], settled={1, 3}, blocked={2}, prior_w=0, status="completed") == 1


def test_project_proposal_requires_a_bound_workspace(binary, tmp_path):
    h = Host(binary, tmp_path)
    with pytest.raises(ValueError):
        session(h).propose(PROJECT + "layout=table", owner_direct=True)
    assert not h.imports


def test_decision_rejects_an_unbound_quote():
    from shilu_rightbrain.daily import EvidenceChanged, decision

    with pytest.raises(EvidenceChanged):
        decision([dict(w=1, text="changed", quote_sha256="a" * 64)], "current")
    assert "未确认" in decision([], "unknown")["text"]
