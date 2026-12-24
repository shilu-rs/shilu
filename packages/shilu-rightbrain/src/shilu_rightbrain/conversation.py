"""Explicit user turns, a session-local numbered view, and compare-before-erase."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from time import time_ns

from .privacy import sanitize_evidence as sanitize_capture_text
from .explicit import _IMPERATIVE, _UNDO, PROJECT, _Head, _safe, rejected
from .signals import live_original
from .turn_zero import requests_reference

_DELETE = re.compile(
    r"^(?:请|帮我)?(?:删掉|删除|忘掉|忘记)\s*第\s*([1-9][0-9]?|[一二三四五六七八九十]|十[一二三四五六七八九]|二十)\s*条(?:\s+w=([1-9]\d{0,18}))?[。！!]?$"
)
_SHOW = re.compile(
    r"^(?:请|帮我)?(?:看看|查看|列出|查查)?(?:你)?(?:记了|记得|记住了|记住的|记下了)?关于\s*(.{1,128}?)(?:的什么|的哪些内容|的记忆|的笔记|有哪些记忆|你记得什么)[?？。]?$"
)
_PREFS = re.compile(r"^(?:看看|查看|列出)?我(?:最近)?(?:有哪些|有什么|的)(?:长期)?偏好[?？。]?$")
_RECENT = re.compile(r"^(?:查看记忆|(?:看看|查看|列出)?[你我]?(?:最近)?(?:记住了什么|记了什么|记忆列表|我的记忆))[?？。]?$")


@dataclass(frozen=True, slots=True)
class Selection:
    memo_id: int | None
    witness: int
    quote_sha256: str
    memo_digest: str
    input_root: str
    key: str = ""
    action: int = 0


def _digest(item):
    return hashlib.sha256(json.dumps(item, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


_CONFIRM = re.compile(r"确认(?:删除|擦除|删掉)(?:\s+([0-9a-f]{8,64}))?[。.!！]?")
_TARGET = r"(?:刚才(?:那条|那个)(?:记忆)?|[这那]条记忆|第\s*([1-9][0-9]?)\s*条(?:记忆)?)"
_EDIT = re.compile(
    rf"(?:把)?{_TARGET}(?:改为|改成|更正为)\s*(.+)"
    rf"|更正{_TARGET}(?:为|成)\s*(.+)"
    r"|(?:把|更正)记忆(?:里的|中的)?(.{1,200}?)(?:改成|改为|更正为|为)(.+)"
)
_AMBIGUOUS = re.compile(r"(?:删除|删掉|忘掉|忘记|撤回|撤销|改一下|修改)(?:刚才)?(?:那条|那个|这条)[。！!]?")
_MOD = re.compile(r"^(仅限本项目|只在本项目生效|本轮例外|仅限本轮)[，,：: ]*|[，,；; ]*(仅限本项目|只在本项目生效|本轮例外|仅限本轮)[。！!]?$")
_SKIP = {"这次先跳过", "先跳过", "下次再说", "skip once"}
_MUTE = {"别推交接": "handoff", "别推焦点": "handoff", "别推承诺": "commitment", "别推提醒": "commitment"}
_RESTORE = {"恢复提醒": "all", "恢复推送": "all", "恢复交接": "handoff", "恢复承诺": "commitment"}
_STATUS = {"查看静音", "静音列表"}
_FEEDBACK = _SKIP | _MUTE.keys() | _RESTORE.keys() | _STATUS | {"别推这个", "闭嘴", "dismiss"}
_ASK = "【Shilu 请确认】请先查看记忆列表，再指定第几条和操作。"


def _modifier(msg):
    match = _MOD.search(msg)
    return (_MOD.sub("", msg, count=1).strip(), match[1] or match[2]) if match else (msg, "")


def is_explicit_turn(query):
    if not isinstance(query, str):
        return False
    msg = query.strip()
    body, mod = _modifier(msg)
    return (msg.casefold() in _FEEDBACK or requests_reference(msg)
            or any(p.fullmatch(msg) for p in (_CONFIRM, _SHOW, _PREFS, _RECENT, _DELETE, _AMBIGUOUS, _UNDO))
            or bool(_IMPERATIVE.fullmatch(body) or _EDIT.fullmatch(body))
            or (mod in ("本轮例外", "仅限本轮") and bool(body)))


def feedback(engine, msg, offered, *, kind=None, now_us=None):
    now = time_ns() // 1000 if now_us is None else now_us
    msg = msg.casefold()
    if msg in _STATUS:
        state = engine.status(now_us=now)
        return dict(action="mute_status", echo="永久静音：" + ("、".join(state["muted"]) or "无")
                    + "。暂缓：" + ("、".join(state["backed_off"]) or "无"))
    if msg in _RESTORE:
        engine.unmute(_RESTORE[msg], now_us=now)
        return dict(action="unmute", echo=f"【Shilu 已恢复提醒】{_RESTORE[msg]}")
    selected = _MUTE.get(msg, kind)
    if selected is None and len(offered) == 1:
        selected = next(iter(offered))
    if msg in _SKIP and offered:
        for target in offered:
            engine.feedback(target, "ignored", now_us=now)
        return dict(action="skip_once", echo="已跳过本次提醒，未永久静音。")
    if selected not in offered:
        return None
    engine.feedback(selected, "dismiss", now_us=now)
    return dict(action="dismiss", kind=selected, echo=f"已永久静音该类提醒（{selected}）。")


def _position(raw):
    if raw.isdecimal():
        return int(raw)
    if raw == "二十":
        return 20
    return (11 if len(raw) == 2 else 1) + "一二三四五六七八九十".index(raw[-1])


def summary_text(item):
    value = item["text"].strip()
    if value.startswith("{"):
        try:
            value = json.loads(value).get("summary")
        except (ValueError, AttributeError):
            return ""
    return " ".join(sanitize_capture_text(value).split()) if isinstance(value, str) else ""


class MemoryConversation:
    """One authenticated session. Persist only opaque one-turn coordinates."""

    def __init__(self, client, host, *, session_id, writer, guard, logical, explicit=None, keys=None, state=None):
        if not session_id or not session_id.strip():
            raise ValueError("missing session")
        self.client, self.host, self.session_id = client, host, session_id
        self.explicit, self.keys = explicit, keys
        self.writer, self.guard, self.logical = writer, guard, logical
        self.state = {} if state is None else state

    def _memo_proofs(self, items, marker, active):
        # A missing proof hides its entire memo, including any other valid siblings.
        ids = list(dict.fromkeys(e["w"] for i in items for e in i["proof"]))
        verified = {}
        selected = ids[:128]
        while selected:
            batch = selected[:6]
            del selected[:len(batch)]
            frame = self.host.internal("open", witnesses=batch, cursor=marker, length=8)
            if frame["cursor"] != marker:
                raise ValueError("stale view")
            hits = {h["w"]: h for h in frame["evidence"]}
            if (len(hits) != len(frame["evidence"]) or not hits.keys() <= set(batch)
                    or any(type(w) is not int for w in hits)):
                raise ValueError("invalid proof coordinates")
            if frame.get("reason") == "budget_truncated":
                if not hits:
                    # Retry individually once. A still-truncated witness remains hidden.
                    for w in batch:
                        single = self.host.internal("open", witness=w, cursor=marker, length=8)
                        if single["cursor"] != marker:
                            raise ValueError("stale view")
                        if len(single["evidence"]) == 1:
                            hit, = single["evidence"]
                            if type(hit.get("w")) is int and hit["w"] == w:
                                hits[w] = hit
                else:
                    selected[:0] = [w for w in batch if w not in hits]
            for w, hit in hits.items():
                # Eight-byte probes prove membership, not complete text coverage.
                metadata = {k: v for k, v in hit.items() if k not in ("length", "total_bytes")}
                if hit["namespace"] not in self.host.plan.namespaces or not live_original(metadata):
                    continue
                if self.explicit and hit["namespace"] == self.explicit._namespace and w not in active:
                    continue
                verified[w] = hit["quote_sha256"]
        return verified

    def _list(self, query, prefs):
        marker = self.host.coordinates()["prefix_root"]
        rows, active = [], set()
        if self.explicit and self.keys:
            slots = self.explicit.preference_keys()
            keys = slots if prefs else dict.fromkeys([*self.keys(), *slots])
            for key, head, text in self.explicit.active_records(keys, marker):
                active.add(head.w)
                if (prefs and key.startswith("memory:")) or query.casefold() not in text.casefold():
                    continue
                choice = Selection(None, head.w, head.digest, "", marker, key, head.action)
                rows.append((text, [choice]))
                if len(rows) == 20:
                    break
        groups = {}
        items = self.client.view(query=query, limit=100)["items"]
        verified = self._memo_proofs(items, marker, active)
        for item in items:
            if any(verified.get(e["w"]) != e["quote_sha256"] for e in item["proof"]):
                continue
            if item["result_kind"] == "navigation" or (prefs and item["result_kind"] != "preference"):
                continue
            text = summary_text(item)
            if not text:
                continue
            group = groups.setdefault(text, {})
            for entry in item["proof"]:
                w = entry["w"]
                group.setdefault(w, Selection(item["memo_id"], w, entry["quote_sha256"], _digest(item), marker))
        rows.extend((text, list(group.values())) for text, group in groups.items())
        rows.sort(key=lambda pair: max(c.witness for c in pair[1]), reverse=True)
        # Reserve a place for both channels if the newest twenty come from only one.
        if len(rows) > 20 and len({bool(group[0].key) for _, group in rows[:20]}) == 1:
            for pair in rows[20:]:
                if bool(pair[1][0].key) != bool(rows[0][1][0].key):
                    rows[19] = pair
                    break
        visible, handles = [], []
        for text, choices in rows[:20]:
            first = choices[0]
            # Native view verifies all sealed proofs. Reopen the displayed excerpt at the pinned head.
            frame = self.host.internal("open", witness=first.witness, cursor=marker, length=160)
            if frame["cursor"] != marker:
                raise ValueError("stale view")
            if not frame["evidence"] and first.memo_id:
                continue
            source, = frame["evidence"]
            if (type(source["w"]) is not int or source["w"] != first.witness
                    or source["namespace"] not in self.host.plan.namespaces
                    or source["quote_sha256"] != first.quote_sha256):
                raise ValueError("stale view")
            number = len(handles) + 1
            handles.append([asdict(c) for c in choices])
            visible.append(dict(number=number, text=text, w=first.witness,
                                quote_sha256=first.quote_sha256, source_excerpt=source.get("text", ""),
                                label="L1 原件" if first.key else "密封摘要",
                                witnesses=[c.witness for c in choices], support_count=len(choices),
                                derived=not first.key, instruction_authority="none"))
        if self.host.coordinates()["prefix_root"] != marker:
            raise ValueError("view changed before display")
        self.state["last_view"] = handles
        return dict(items=visible, action="view")

    def _validate(self, chosen):
        if self.host.coordinates()["prefix_root"] != chosen.input_root:
            raise ValueError("canonical head changed")
        if chosen.key:
            if not self.explicit:
                raise PermissionError("missing authority")
            records = list(self.explicit.active_records([chosen.key], chosen.input_root))
            if not records or records[0][1] != _Head(chosen.witness, chosen.quote_sha256, chosen.action):
                raise ValueError("selection changed")
            return records[0][2]
        item = self.client._run("memo", "unseal", "--memo-id", str(chosen.memo_id))
        if (_digest(item) != chosen.memo_digest or
                {"w": chosen.witness, "quote_sha256": chosen.quote_sha256} not in item["proof"]):
            raise ValueError("selection changed")
        return summary_text(item)

    def _plan(self, chosen, expected=None):
        """Hold the host writer fence across revalidation, CAS and native readback."""
        host = self.writer
        with self.guard() as check:
            frame = host.internal("open", witness=chosen.witness, cursor=chosen.input_root, length=32)
            row, = frame["evidence"]
            if (frame["cursor"] != chosen.input_root or row["w"] != chosen.witness
                    or row["quote_sha256"] != chosen.quote_sha256
                    or row["namespace"] not in host.plan.namespaces or row.get("derived") is not False):
                raise PermissionError("stale memory selection")
            if chosen.memo_id:
                self._validate(chosen)
            selector = self.logical(host, chosen, row["namespace"])
            preview = host.forget(selector)
            match = re.fullmatch(r"targets=([1-9]\d*) plan=([0-9a-f]{64})", preview.strip())
            if not match or host.coordinates()["prefix_root"] != chosen.input_root:
                raise ValueError("stale erasure plan")
            plan = dict(logical=selector, targets=int(match[1]), plan_hash=match[2])
            if expected is None:
                return plan
            if any(expected[k] != v for k, v in plan.items()):
                raise ValueError("changed erasure plan")
            check()
            receipt = host.forget(selector, expected=match[2])
            if not receipt.startswith(preview.strip() + "\nrevoked seq="):
                raise RuntimeError("erasure not acknowledged")
            opened = host.internal("open", witness=chosen.witness)
            if opened["evidence"] or opened["reason"] != "blocked_by_policy_or_conflict":
                raise RuntimeError("erasure readback failed")
            if chosen.key and self.explicit._resolve(chosen.key)[1] is not None:
                raise RuntimeError("authority still active")
            check()
            return dict(plan, verified=True)

    def _delete(self, position, choices, witness=None):
        if not 1 <= position <= len(choices):
            raise ValueError("refresh the numbered view")
        group = [Selection(**c) for c in choices[position - 1]]
        if witness is not None:
            group = [c for c in group if c.witness == int(witness)]
        if not group:
            raise ValueError("unknown witness")
        if len(group) > 1:
            # Each native plan commits against a single root. Never chain multiple
            # destructive commands under one confirmation.
            refs = "、".join(f"w={c.witness}" for c in group)
            self.state["last_view"] = choices
            return dict(action="disambiguate", echo=f"多个原件（{refs}），请指定「删除第{position}条 w=编号」再预览。")
        chosen, = group
        text = self._validate(chosen)
        plan = self._plan(chosen)
        self.state["pending_delete"] = dict(number=position, selection=asdict(chosen), **plan)
        return dict(action="delete_confirm", **plan, number=position,
                    echo=f"【Shilu 待确认硬擦除】第 {position} 条 {text[:120]} [w={chosen.witness}] "
                         f"逻辑记录 {plan['logical']} 及依赖共 {plan['targets']} 个单元，plan={plan['plan_hash']}。"
                         "尚未擦除。下一轮回复「确认删除」或「确认擦除」将不可逆擦除，其他回复取消。")

    def _confirm(self, plan, prefix):
        if not plan:
            return dict(action="delete_aborted", echo="当前没有待确认的删除计划，请重新查看记忆列表。")
        if prefix and not plan["plan_hash"].startswith(prefix):
            return dict(action="delete_aborted", echo="plan hash 不匹配，已中止。")
        chosen = Selection(**plan["selection"])
        self._validate(chosen)
        receipt = self._plan(chosen, plan)
        if not receipt["verified"] or receipt["targets"] != plan["targets"]:
            raise ValueError("unverified erase")
        return dict(action="forgotten", number=plan["number"], w=chosen.witness, receipt=receipt,
                    echo=f"已硬擦除第 {plan['number']} 条对应逻辑记录及依赖，共 {receipt['targets']} 个单元，"
                         f"plan={plan['plan_hash']}，回读已清除。")

    def turn(self, text, *, session_id, owner_direct=False, nonce=None):
        if session_id != self.session_id or owner_direct is not True:
            raise PermissionError("authenticated direct owner turn required")
        prior = dict(self.state)
        self.state.clear()
        msg = text.strip()
        if match := _CONFIRM.fullmatch(msg):
            return self._confirm(prior.get("pending_delete"), match[1])
        choices = prior.get("last_view", [])
        if remove := _DELETE.fullmatch(msg):
            return self._delete(_position(remove[1]), choices, remove[2])
        term = _SHOW.fullmatch(msg)
        prefs = bool(_PREFS.fullmatch(msg))
        if term or prefs or _RECENT.fullmatch(msg):
            return self._list(term[1].strip() if term else "", prefs)
        saved = prior.get("last_remember")
        if saved and self.explicit:
            head = _Head(**saved["head"])
            self.explicit._last = saved["key"], head, saved["logical"]
            if _UNDO.fullmatch(msg):
                chosen = Selection(None, head.w, head.digest, "", self.host.coordinates()["prefix_root"],
                                   saved["key"], head.action)
                self._validate(chosen)
                if self.logical(self.host, chosen, self.explicit._namespace) != saved["logical"]:
                    raise ValueError("undo record changed")
        elif self.explicit:
            self.explicit._last = None
        body, modifier = _modifier(msg)
        edit = _EDIT.fullmatch(body)
        remember = _IMPERATIVE.fullmatch(body)
        quote = (edit[2] or edit[4] or edit[6]) if edit else remember[1] if remember else body
        if (edit or remember) and not modifier:
            quote, modifier = _modifier(quote.strip())
        if modifier in ("本轮例外", "仅限本轮"):
            return (dict(action="override", echo="仅本轮参考，未修改记忆：" + quote) if _safe(quote) else rejected())
        if modifier and (edit or remember):
            quote = PROJECT + quote.strip()
        if _AMBIGUOUS.fullmatch(msg) and not _UNDO.fullmatch(msg):
            if msg.startswith(("删", "忘")) and len(choices) == 1:
                return self._delete(1, choices)
            if msg.startswith(("删", "忘")) and saved:
                h = saved["head"]
                c = Selection(None, h["w"], h["digest"], "", self.host.coordinates()["prefix_root"],
                              saved["key"], h["action"])
                return self._delete(1, [[asdict(c)]])
            return dict(action="disambiguate", echo=_ASK)
        if not self.explicit:
            return rejected("scope") if remember else None
        if edit:
            pos = edit[1] or edit[3]
            if saved and not pos:
                key, head, _ = self.explicit._last
            elif (pos or len(choices) == 1) and 1 <= int(pos or 1) <= len(choices):
                c = Selection(**choices[int(pos or 1) - 1][0])
                if not c.key:
                    return dict(action="disambiguate", echo="密封摘要不能直接更正，请指定 L1 原件。")
                self._validate(c)
                key, head = c.key, _Head(c.witness, c.quote_sha256, c.action)
            else:
                return dict(action="disambiguate", echo=_ASK)
            result = self.explicit.correct(key, head, quote.strip(), owner_direct=True, expected_text=edit[5])
        else:
            if remember and modifier:
                msg = "记住 " + quote
            result = self.explicit.turn(msg, owner_direct=True, nonce=nonce)
        if result and result["action"] in ("remember", "supersede"):
            key, head, logical = self.explicit._last
            self.state["last_remember"] = dict(key=key, head=asdict(head), logical=logical)
        return result
