"""Exact owner controls. A prefixed payload is never itself a session control."""

import re

_ON = {"开启无痕模式", "进入无痕模式", "开启无痕", "无痕模式", "本次无痕", "接下来无痕", "别读旧偏好也别记", "incognito on", "enable incognito"}
_OFF = {"关闭无痕模式", "退出无痕模式", "关闭无痕", "退出无痕", "恢复正常记忆", "incognito off", "disable incognito"}
_PREFIX = re.compile(r"^(?:本轮无痕|本次无痕|incognito)\s*[:：]\s*", re.I)

def control(msg: str) -> bool | None:
    key = msg.strip().rstrip("。.!！").casefold()
    return True if key in _ON else False if key in _OFF else None

def strip_incognito_prefix(msg: str) -> tuple[bool, str]:
    text, count = _PREFIX.subn("", msg.strip(), count=1)
    return bool(count), text

def is_incognito_active(state, *, now_ns=None) -> bool:
    """The session policy persists. Only the shared-service lease may expire."""
    if not isinstance(state,dict) or state.get("incognito") is not True:
        return False
    return now_ns is None or _leased(state,now_ns,86400)

def _leased(state, now_ns, seconds):
    stamp=state.get("saved_at_ns")
    return type(stamp) is not int or stamp<0 or now_ns-stamp<seconds*10**9

def private_lease(state, now_ns):
    return (is_incognito_active(state,now_ns=now_ns) or (state.get("private_turn") is True and _leased(state,now_ns,300)))

def is_incognito_turn(msg, state=None) -> bool:
    return is_incognito_active(state) or control(msg) is True or strip_incognito_prefix(msg)[0]

def private_span(active, content):
    """A redacted or incomplete replay never infers an exit from assistant text."""
    if isinstance(content, list):
        content = "".join(v.get("text", "") for v in content if isinstance(v, dict))
    if not isinstance(content, str):
        return active
    toggle = control(content)
    return toggle if toggle is not None else active or strip_incognito_prefix(content)[0]
