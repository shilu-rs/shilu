"""Explicit user turns, a session-local numbered view, and compare-before-erase."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Callable

_DELETE = re.compile(
    r"^(?:请|帮我)?(?:删掉|删除|忘掉|忘记)\s*第\s*([1-9][0-9]?|[一二三四五六七八九十]|十[一二三四五六七八九]|二十)\s*条[。！!]?$"
)
_SHOW = re.compile(
    r"^(?:请|帮我)?(?:看看|查看|列出|查查)?(?:你)?(?:记了|记得|记住了|记住的|记下了)?关于\s*(.{1,128}?)(?:的什么|的哪些内容|的记忆|的笔记|有哪些记忆|你记得什么)[?？。]?$"
)
_PREFS = re.compile(
    r"^(?:看看|查看|列出)?我(?:最近)?(?:有哪些|有什么|的)(?:长期)?偏好[?？。]?$"
)
_RECENT = re.compile(
    r"^(?:看看|查看|列出)?(?:你)?(?:最近)?(?:记住了什么|记了什么|记忆列表|我的记忆)[?？。]?$"
)


@dataclass(frozen=True, slots=True)
class Selection:
    memo_id: int
    witness: int
    quote_sha256: str
    memo_digest: str
    input_root: str


def _digest(item):
    return hashlib.sha256(
        json.dumps(item, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


class MemoryConversation:
    """One instance per authenticated conversation. No persisted plaintext history."""

    def __init__(
        self, client, host, erase: Callable[[Selection], dict], *, session_id: str
    ):
        if not session_id or not session_id.strip():
            raise ValueError("missing session")
        self.client = client
        self.host = host
        self.erase = erase
        self.session_id = session_id
        self._selection = ()
        self._last_query = ""

    def turn(self, text: str, *, session_id: str, owner_direct: bool = False):
        if session_id != self.session_id or owner_direct is not True:
            raise PermissionError("authenticated direct owner turn required")
        msg = text.strip()
        remove = _DELETE.fullmatch(msg)
        if remove:
            raw = remove[1]
            digits = "一二三四五六七八九十"
            if raw.isdecimal():
                position = int(raw)
            elif raw == "二十":
                position = 20
            elif len(raw) == 2:
                position = 11 + digits.index(raw[1])
            else:
                position = 1 + digits.index(raw)
            return self._remove(position)
        self._selection = ()
        term = _SHOW.fullmatch(msg)
        preferences = bool(_PREFS.fullmatch(msg))
        if not (term or preferences or _RECENT.fullmatch(msg)):
            return None
        query = term[1].strip() if term else ""
        marker = self.host.coordinates()["prefix_root"]
        items = self.client.view(query=query, limit=100)["items"]
        visible = []
        handles = []
        for item in items:
            if item["result_kind"] == "navigation":
                continue
            if preferences and item["result_kind"] != "preference":
                continue
            # A numbered row addresses exactly one cited source. Composite
            # summaries show individual support rows rather than a broad delete.
            for entry in item["proof"]:
                opened = self.host.internal(
                    "open", witness=entry["w"], cursor=marker, length=160
                )
                evidence = opened["evidence"]
                if opened.get("cursor") != marker or len(evidence) != 1:
                    raise ValueError("stale view")
                source = evidence[0]
                if (
                    source["w"] != entry["w"]
                    or source["quote_sha256"] != entry["quote_sha256"]
                ):
                    raise ValueError("proof changed")
                handles.append(
                    Selection(
                        item["memo_id"],
                        entry["w"],
                        entry["quote_sha256"],
                        _digest(item),
                        marker,
                    )
                )
                visible.append(
                    dict(
                        number=len(handles),
                        text=item["text"],
                        w=entry["w"],
                        quote_sha256=entry["quote_sha256"],
                        source_excerpt=source.get("text", ""),
                        derived=True,
                        instruction_authority="none",
                    )
                )
                if len(handles) == 20:
                    break
            if len(handles) == 20:
                break
        if self.host.coordinates()["prefix_root"] != marker:
            raise ValueError("view changed before display")
        self._selection = tuple(handles)
        self._last_query = query
        return {
            "items": visible,
            "action": "view",
            "deletion_scope": "cited logical record and dependent evidence",
        }

    def _remove(self, position):
        choices, self._selection = self._selection, ()
        if not 1 <= position <= len(choices):
            raise ValueError("refresh the numbered view")
        chosen = choices[position - 1]
        if self.host.coordinates()["prefix_root"] != chosen.input_root:
            raise ValueError("canonical head changed")
        current = self.client.view(query=self._last_query, limit=100)["items"]
        if not any(_digest(x) == chosen.memo_digest for x in current):
            raise ValueError("selection changed")
        receipt = self.erase(chosen)
        return dict(
            action="forgotten", number=position, w=chosen.witness, receipt=receipt
        )
