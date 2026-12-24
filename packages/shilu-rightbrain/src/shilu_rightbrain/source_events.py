"""Turn verified native coordinates into session-start candidates. Never infer a speaker."""

from __future__ import annotations

import re
from datetime import datetime
from hashlib import sha256

from .episode_periods import audience_reference
from .explicit import authority_key
from .signals import EventSignal, live_original

_DUE = re.compile(r"(?<!\d)(20\d\d)[-/年](\d\d?)[-/月](\d\d?)日?[ T]+(\d\d?):(\d\d)(?![\d:+-]|Z)")
_COMMIT = re.compile(
    r"我(?:会|要|负责|承诺)|截止|会前|开会|会议|交付|提醒|\b(?:due|deadline|meeting|I will)\b", re.I
)
_CANCEL = re.compile(
    r"取消|暂缓|延期|改期|无需|不要|不用|\b(?:cancel\w*|postpon\w*|rescheduled)\b", re.I
)


def due_time(text, zone):
    if not _COMMIT.search(text) or _CANCEL.search(text) or len(matches := _DUE.findall(text)) != 1:
        return None
    try:
        moment = datetime(*map(int, matches[0]), tzinfo=zone)
        if moment.utcoffset() is None or moment.utcoffset() != moment.replace(fold=1).utcoffset():
            return None
        return int(moment.timestamp()) * 1_000_000
    except (ValueError, OverflowError, OSError):
        return None


def _tag(value):
    return sha256(value.encode()).hexdigest()


def _mentions(text, topic):
    return len(topic.strip()) >= 2 and bool(
        re.search(
            r"(?<![a-z0-9_])" + re.escape(topic.strip()) + r"(?![a-z0-9_])", text, re.I | re.ASCII
        )
    )


def nominate(row, *, source, scope, topic, session_id, cwd_root, now_us, zone, waterline):
    """Return an offer candidate and metadata for revalidation on the disclosure path.

    Source class is assigned by the authenticated namespace binding. Scope and
    origin are checked against the original. No chat is bound to a repo by default.
    """
    if (
        source not in ("host", "chat", "confirmed")
        or not live_original(row)
        or row.get("kind") != 1
        or row.get("derived") is not False
        or scope not in ("work", "personal")
        or row.get("scope") != scope
        or row.get("actor") != "owner"
        or row.get("forward_origin") != "direct"
        or not isinstance(topic, str)
        or not topic.strip()
        or not session_id
    ):
        return None
    session = row.get("session_tag")
    root = row.get("cwd_root", "")
    stamp = row.get("observed_us")
    text = row.get("text")
    if (
        not isinstance(session, str)
        or not re.fullmatch("[0-9a-f]{64}", session)
        or session == _tag(session_id)
        or type(stamp) is not int
        or not 0 < stamp <= now_us
        or not isinstance(text, str)
        or _tag(text) != row.get("quote_sha256")
        or audience_reference(row) == "unknown"
    ):
        return None
    if (source == "host" or (source == "confirmed" and scope == "work")) and (
        not root or root != cwd_root
    ):
        return None
    if root and root != cwd_root:
        return None
    if source == "chat" and row.get("topic_tag") == session:
        # A chat room identifies the audience, never the subject.
        if not _mentions(text, topic):
            return None
    elif row.get("topic_tag"):
        if row["topic_tag"] != _tag(topic):
            return None
    elif not _mentions(text, topic):
        return None
    due = due_time(text, zone)
    if _CANCEL.search(text):
        # This veto is evaluated only after topic and root verification. A
        # cancellation in a new meeting can supersede an older meeting's focus.
        return None, {"stop_focus": source == "host", "stop_due": session}
    if due is not None and not now_us < due <= now_us + 1_800_000_000:
        # A second appointment is not a cancellation of the first.
        return (None, {"stop_focus": True}) if source == "host" else None
    if due is not None:
        kind = "commitment"
    elif source == "host":
        kind = "handoff"
    else:
        return None
    event = EventSignal(
        kind,
        "owner",
        scope,
        topic,
        session,
        stamp,
        row["w"],
        row["quote_sha256"],
        "owner",
        audience_reference(row),
        "direct",
        waterline,
        due,
        cwd_root=root,
    )
    tag = dict(
        domain_id="owner",
        scope=scope,
        topic=topic,
        session_id=session,
        cwd_root=root,
        due_us=due,
        waterline=waterline,
    )
    if source == "confirmed":
        try:
            key = authority_key(row)
        except ValueError:
            return None
        tag.update(key=key, authority_confirmed=True)
    return event, tag
