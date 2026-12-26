from datetime import datetime, timezone
from hashlib import sha256

import pytest

from shilu_rightbrain.conversation import is_explicit_turn
from shilu_rightbrain.experience import format_provenance_line, route
from shilu_rightbrain.history_hint import _focus_title, is_substantive_handoff
from shilu_rightbrain.incognito import is_incognito_active, is_incognito_turn, strip_incognito_prefix
from shilu_rightbrain.source_events import nominate
from shilu_rightbrain.turn_zero import conditional_reference, requests_reference


@pytest.mark.parametrize("on,off", [
    ("开启无痕模式", "关闭无痕模式"), ("进入无痕模式", "退出无痕模式"), ("开启无痕", "关闭无痕"),
    ("无痕模式", "退出无痕"), ("本次无痕", "恢复正常记忆"), ("接下来无痕", "incognito off"),
    ("别读旧偏好也别记", "disable incognito"), ("incognito on", "incognito off"),
    ("Enable Incognito", "Disable incognito"),
])
def test_session_privacy(on, off):
    state = {"last_remember": {"old": 1}}
    assert is_explicit_turn(on) and is_explicit_turn(off)
    assert route(None, on, state)["action"] == "incognito_on"
    assert is_incognito_active(state) and state == {"incognito": True}
    for msg in ("记住蓝色", "把刚才那条改为短句", "确认删除", "撤回刚才那条", "别推交接"):
        assert route(None, msg, state)["action"] == "incognito_blocked"
        assert state == {"incognito": True}
    request = "按我平时的格式回答"
    assert is_incognito_turn(request, state) and not requests_reference(request, state=state)
    assert not conditional_reference(request, None, state=state, scope="work", open_witness=None)
    assert route(None, request, state) is None
    assert route(None, off, state)["action"] == "incognito_off"
    assert state == {} and requests_reference(request, state=state)


@pytest.mark.parametrize("prefix", ["本轮无痕：", "本次无痕：", "incognito: "])
def test_one_turn(prefix):
    state = {}
    msg = prefix + "use my usual style"
    assert strip_incognito_prefix(msg) == (True, "use my usual style")
    assert is_explicit_turn(msg) and is_incognito_turn(msg, state)
    assert not requests_reference(msg) and route(None, msg, state) is None
    assert route(None, prefix + "记住 sky", state)["action"] == "incognito_blocked"
    assert not is_incognito_turn("下一轮", state) and not state


def test_receipt_filters_and_caps():
    valid = dict(w=101, quote_sha256="F" * 64, text="never disclose")
    invalid = [None, {}, dict(valid, verified=False), dict(valid, w=False), dict(valid, w=0), dict(valid, w="101"),
               dict(valid, quote_sha256="z"*64), dict(valid, quote_sha256="a"*63)]
    assert format_provenance_line(invalid) == ""
    assert format_provenance_line([valid]*2 + invalid) == "[Shilu 本轮参考：1 条（w=101）· 可随时查删]"
    line = format_provenance_line(dict(valid, w=i) for i in range(1, 9))
    assert "w=5, +3" in line and "w=6" not in line and "\n" not in line
    assert len(format_provenance_line(dict(valid, w=10**50+i) for i in range(10))) <= 140
    assert format_provenance_line(incognito=True) == "[Shilu 无痕模式：未读旧偏好，未写新记忆]"


ACK = "同意。你综合起来，然后让我看看最终情况，再等明天全量的跑分情况。"


def candidate(text):
    def digest(value):
        return sha256(value.encode()).hexdigest()
    now = int(datetime(2025, 1, 1, tzinfo=timezone.utc).timestamp()*1e6)
    row = dict(w=1, quote_sha256=digest(text), text=text, kind=1, scope="work", actor="owner",
               session_tag=digest("before"), topic_tag=digest("task"), audience_ref="self",
               forward_origin="direct", observed_us=now-100, cwd_root="repo", derived=False)
    return nominate(row, source="host", scope="work", topic="task", session_id="new",
                    cwd_root="repo", now_us=now, zone=timezone.utc, waterline=1)


@pytest.mark.parametrize("ack", [ACK, "好的。按这个来。", "OK. Go ahead with that.", "按这个来。", "Do it."])
def test_acknowledgement_is_not_a_handoff(ack):
    assert not is_substantive_handoff("<user_request>" + ack + "</user_request>")
    assert candidate(ack) is None
    assert not _focus_title(ACK)


def test_short_tasks_and_due_dates_survive():
    for task in ("修复导入", "Ship alpha", "Orion"):
        assert candidate(task)[0].kind == "handoff"
    assert candidate("同意。我会在 2025-01-01 00:15 交付")[0].kind == "commitment"
