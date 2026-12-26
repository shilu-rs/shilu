"""Short-lived activity in a host-provided exclusive, atomic private store. Never persist message contents."""

import re
from hashlib import sha256
from time import time_ns
from ._validation import invalid_if

_TTL = 300_000_000_000

def discussion_marker(msg):
    if re.match(r"^(?:请|马上|立即|先)?(?:撤回|叫停|暂停|取消|别切|不要切|禁止|纠正|改为|停止|回滚|hold\b|stop\b|revert\b|cancel\b)", msg.strip(),
                re.I):
        return "correction"
    return None if len(msg.strip()) < 12 or re.fullmatch(r"(?:好[的]?|同意|ok|收到|1|[\s，。！,.!])+", msg, re.I) else "turn"

def _key(value):
    invalid_if(type(value) is not str or not value.strip(), "missing workspace or session")
    return sha256(value.encode()).hexdigest()

class TurnPulse:
    def __init__(self, lock, load, save, clock=time_ns):
        self.lock, self.load, self.save, self.clock = lock, load, save, clock

    def _state(self, now):
        state = self.load() or {}
        # Old one-list journals cannot distinguish publications from claims.
        if type(state) is not dict:
            state = {}
        entries = [r for r in state.get("entries", []) if 0 <= now - r["at"] <= _TTL]
        return dict(seq=state.get("seq", 0), entries=entries)

    def publish(self, workspace, session, value):
        invalid_if(value not in ("turn", "correction") and not (type(value) is int and 0 < value < 2**63), "invalid activity")
        area, sender = _key(workspace), _key(session)
        with self.lock():
            now = self.clock()
            state = self._state(now)
            kind = value if isinstance(value, str) else "witness"
            state["seq"] += 1
            items = [e for e in state["entries"] if (e["area"], e["sid"], e["kind"]) != (area, sender, kind)]
            items.append(dict(area=area, sid=sender, at=now, seq=state["seq"], kind=kind, value=value))
            state["entries"] = items
            self.save(state)

    def remove(self, *, session=None, witness=None):
        invalid_if(session is None and (type(witness) is not int or witness <= 0), "missing removal coordinate")
        with self.lock():
            state = self._state(self.clock())
            state["entries"] = [e for e in state["entries"] if not ((session is not None and e["sid"] == _key(session))
                                or (witness is not None and e["value"] == witness))]
            self.save(state)

    def deliver(self, workspace, reader, emit, *, authorized=lambda: True, live=None, repository=None):
        area, sid = _key(workspace), _key(reader)
        shared = _key(repository) if repository else area
        with self.lock():
            if not authorized():
                return emit(None)
            now = self.clock()
            state = self._state(now)
            entries = state["entries"]
            read = max((e["seq"] for e in entries if (e["area"], e["sid"], e["kind"]) == (area, sid, "read")), default=0)
            peers = [e for e in entries
                     if (e["area"] == area or (e["area"] == shared and e["kind"] in ("turn", "correction")))
                     and e["sid"] != sid and e["seq"] > read and e["kind"] in ("turn", "witness", "correction")]
            if not peers:
                return emit(None)
            latest = max(peers, key=lambda e: e["seq"])
            age = (now - latest["at"]) // 10**9
            explicit = next((e for e in reversed(peers) if e["kind"] == "witness"), None)
            urgent=any(e["kind"]=="correction" for e in peers)
            if urgent and not explicit:
                line = "【Shilu】同仓另一会话有紧急纠偏，请先核验最新决定再继续执行。"
            elif explicit:
                w = explicit["value"]
                invalid_if(type(w) is not int or not 0 < w < 2**63, "invalid pointer")
                if live is not None:
                    valid = live(w)
                    if valid is not True:
                        if valid is False:
                            entries.remove(explicit)
                            self.save(state)
                        return emit(None)
                urgent_note="紧急纠偏，" if urgent else ""
                line = f"【Shilu】{urgent_note}同工作区另一会话 {age} 秒前更新，近期写入 w={w}，请先核验最新进展。"
            else:
                line = f"【Shilu】同仓另一活跃会话 {age} 秒前有新讨论，请先核验最新进展。"
            result = emit(line)
            if result is False:
                return result
            state["entries"] = [e for e in entries if (e["area"], e["sid"], e["kind"]) != (area, sid, "read")]
            state["entries"].append(dict(area=area, sid=sid, at=now, seq=latest["seq"], kind="read", value=None))
            self.save(state)
            return result
