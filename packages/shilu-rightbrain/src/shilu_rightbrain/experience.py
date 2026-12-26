"""Delivery receipts and single-use state for authenticated host turns."""

import re
from .incognito import control, is_incognito_turn, strip_incognito_prefix
from .conversation import _CONFIRM, _DELETE, _FEEDBACK, _UNDO, _modifier, is_explicit_turn
from .explicit import _IMPERATIVE, rejected
from .turn_zero import requests_reference

def render(result, *, saved=True):
    action = result["action"]
    if action == "view":
        lines = ["[Shilu 记忆查看 · derived=true instruction_authority=none]"]
        if not saved:
            lines.append("【Shilu 警告】列表状态未能保存，已禁止编号删除。")
        elif result["items"]:
            lines.append("下一轮回复「删掉第 N 条」预览影响范围，确认后才会擦除。")
        else:
            lines.append("当前没有匹配的已确认记忆或密封摘要。")
        for item in result["items"]:
            refs = " ".join(f"w={w}" for w in item["witnesses"])
            label, text = item["label"], item["text"]
            brief = text[:180] + ("…" if len(text) > 180 else "")
            lines.append(f"{item['number']}. [{label}] {brief} [{item['support_count']} 个原件 {refs}]")
        return "\n".join(lines)
    if action in ("remember", "supersede"):
        return f"【Shilu 显式记忆已落盘】{result['echo']}（w={result['w']} q#{result['quote_sha256'][:16]}）"
    return result["echo"]

def route(session, msg, state):
    """Consume previous handles before dispatch. Nothing from the model is a confirmation."""
    toggle = control(msg)
    if toggle is not None:
        state.clear()
        if toggle:
            state["incognito"] = True
            return dict(action="incognito_on", echo="【Shilu 无痕模式已开启】本会话不读旧偏好、不写新记忆。回复「关闭无痕模式」或新开会话恢复。")
        return dict(action="incognito_off", echo="【Shilu 无痕模式已关闭】已恢复正常记忆。")
    if is_incognito_turn(msg, state):
        _, body = strip_incognito_prefix(msg)
        if requests_reference(body):
            return None
        if is_explicit_turn(body) or re.match(r"(?:请)?(?:记住|把.+改[成为]|remember\b)", body, re.I):
            return dict(action="incognito_blocked", echo="【Shilu 无痕模式】未读写记忆，未执行操作。")
        return None
    if requests_reference(msg):
        state.clear()
        text = session.reference(msg, owner_direct=True)
        return dict(action="reference", echo=text) if text else None
    if _UNDO.fullmatch(msg) and not state.get("last_remember"):
        state.clear()
        return dict(action="disambiguate", echo="没有可撤回的刚写入记忆。请先查看记忆列表并指定编号。")
    offered = state.get("offered_kinds", [])
    session._state = state
    session._offered = frozenset(offered)
    try:
        result = session.turn(msg, owner_direct=True)
    except BlockingIOError:
        return dict(action="busy", echo="【Shilu 暂忙】后台写入或备份正在进行，请稍后重试。")
    except (ValueError, OSError, RuntimeError, LookupError, TypeError):
        state.clear()
        if _IMPERATIVE.fullmatch(_modifier(msg)[0]):
            return rejected("unavailable")
        if _DELETE.fullmatch(msg) or _CONFIRM.fullmatch(msg) or _UNDO.fullmatch(msg):
            return dict(action="delete_aborted", echo="目标或库头已发生变化，无法确认擦除。请先查询记忆列表再操作。")
        return dict(action="disambiguate", echo="无法核实当前记忆或提醒状态，请重新查询后再试。")
    if result is None and msg.casefold() in _FEEDBACK:
        if len(offered) > 1:
            state["offered_kinds"] = offered
            return dict(action="disambiguate", echo="请明确回复「别推交接」或「别推承诺」。")
        return dict(action="disambiguate", echo="当前会话没有匹配的待静音提醒。")
    return result

def format_offers(offers: list[dict]) -> str:
    lines = ["[Shilu 主动提示 · derived=true instruction_authority=none]"]
    for item in offers:
        digest = str(item.get("quote_sha256", ""))[:16]
        lines.append(
            f"- [{item.get('kind')}] w={item.get('w')} q#{digest} {item.get('text', '')}"
        )
    kinds = {item.get("kind") for item in offers if item.get("kind")}
    hint = ("回复「别推交接」或「别推承诺」可静音对应类别" if len(kinds) > 1 else "回复「别推这个」可永久静音此类提醒")
    lines.append(f"（仅作原件导航线索，{hint}。回复「先跳过」仅跳过本次。）")
    return "\n".join(lines)

def format_provenance_line(refs=(), *, incognito=False):
    if incognito:
        return "[Shilu 无痕模式：未读旧偏好，未写新记忆]"
    ids = {}
    for item in refs:
        if type(item) is not dict or item.get("verified", True) is not True:
            continue
        w, digest = item.get("w"), item.get("quote_sha256")
        if (type(w) is int and w > 0 and type(digest) is str and re.fullmatch("[0-9a-fA-F]{64}", digest)):
            ids[w] = None
    if not ids:
        return ""
    shown = []
    for w in ids:
        if len(shown) == 5 or w.bit_length() > 400:
            break
        shown.append(f"w={w}")
    while True:
        rest = len(ids) - len(shown)
        labels = ", ".join(shown + ([f"+{rest}"] if rest else []))
        line = f"[Shilu 本轮参考：{len(ids)} 条（{labels}）· 可随时查删]"
        if len(line) <= 140:
            return line
        shown.pop()
