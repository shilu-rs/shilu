import pytest
from shilu_rightbrain.incognito import control, is_incognito_turn, strip_incognito_prefix

@pytest.mark.parametrize("on,off", [
    ("开启无痕模式", "关闭无痕模式"), ("进入无痕模式", "退出无痕模式"), ("开启无痕", "关闭无痕"),
    ("无痕模式", "退出无痕"), ("本次无痕", "恢复正常记忆"), ("接下来无痕", "incognito off"),
    ("别读旧偏好也别记", "disable incognito"), ("incognito on", "incognito off"),
    ("Enable Incognito", "Disable incognito"),
])
def test_session_privacy(on, off):
    assert control(on) is True and control(off) is False
    assert is_incognito_turn(on)
    assert is_incognito_turn("ordinary request", {"incognito": True})


@pytest.mark.parametrize("prefix", ["本轮无痕：", "本次无痕：", "incognito: "])
def test_one_turn(prefix):
    msg = prefix + "use my usual style"
    assert strip_incognito_prefix(msg) == (True, "use my usual style")
    assert is_incognito_turn(msg)
    assert not is_incognito_turn("下一轮")
