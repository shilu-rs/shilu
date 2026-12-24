"""Owner-only, turn-zero observations. The caller supplies a local, unsynced state path.

Supply the complete candidate history for the topic, in any order. The newest
handoff from a different session is the previous focus. Session and due time
come from the event producer, while open_witness must reauthorize the original
in the owner store on every delivery. Never cache its response. Handoffs
and bound commitments require the same opaque workspace ID in the event,
original and caller. An unbound commitment has no workspace in either proof
or event and shares one receipt across workspaces.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from collections.abc import Callable, Iterable
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from .privacy import sanitize_evidence as sanitize_capture_text
from .history_hint import NOTICE, navigation_only
from .memo import _identifier, _unique_object
from .operator_memo import digest, has_visible_text

_HOUR = 3_600_000_000
_DAY = 24 * _HOUR
_MAX_US = 253402300800000000  # first instant outside datetime's range
_UNVERIFIED = "存在同主题历史原件，受众和转发来源未核实，按需查看。"
_KINDS = ("handoff", "commitment")
# A communication gap never establishes anyone else's state of knowledge.
_UNAWARE = re.compile(
    r"不知情|不知道|不知晓|没(?:有)?(?:听说|得知)|尚未(?:获悉|得知)|未被告知"
    r"|\b(?:unaware|uninformed|does(?:n['’]t| not) know|do(?:n['’]t| not) know|"
    r"(?:has|have) not been (?:told|informed))\b", re.IGNORECASE,
)
_HEX = re.compile("[a-f0-9]{64}")
_FIELDS = ("w", "quote_sha256", "domain_id", "scope", "topic", "observed_us",
           "actor", "audience_ref", "forward_origin")


@dataclass(frozen=True, slots=True, repr=False)
class EventSignal:
    kind: Literal["handoff", "commitment"]
    domain_id: str
    scope: str
    topic: str
    session_id: str
    observed_us: int
    w: int
    quote_sha256: str
    actor: str
    audience_ref: str
    forward_origin: str
    waterline: str | int | dict
    due_us: int | None = None
    cwd_root: str = ""


def current_original(row):
    """Append revisions add history. A replacement chain only admits its head."""
    chain = row.get("family_kind") == "revision_chain" or row.get("revision_chain", False) is not False
    latest = row.get("is_latest", not chain)
    return latest is True or (latest is False and not chain and row.get("family_kind") == "append_container")


def live_original(row: dict) -> bool:
    """Check liveness and full coverage, independently of identity and authority."""
    if type(row) is not dict or any(row.get(flag, False) is not False for flag in (
        "stale", "superseded", "revoked", "erased", "head_erased", "truncated",
        "challenged", "unknown_after_erasure", "derived",
    )):
        return False
    if not current_original(row):
        return False
    if "offset" in row and (type(row["offset"]) is not int or row["offset"] != 0):
        return False
    if "length" in row or "total_bytes" in row:
        if type(row.get("text")) is not str:
            return False
        try:
            size = len(row["text"].encode())
        except UnicodeEncodeError:
            return False
        for name in ("length", "total_bytes"):
            if name in row and (type(row[name]) is not int or row[name] != size):
                return False
    return True


def _clock(value) -> bool:
    return type(value) is int and 0 <= value < _MAX_US


def _label(value) -> bool:
    return (type(value) is str and 0 < len(value) <= 512 and value.isprintable()
            and value == value.strip() and sanitize_capture_text(value) == value)


def _root(value) -> bool:
    # Host-assigned opaque token. Never put a filesystem path in an offer.
    return _label(value) and re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.:-]*", value) is not None


def _waterline(value, depth=0) -> bool:
    if type(value) is dict:
        # Check keys as assignments too. A bare credential name and its
        # separate value can each pass the label filter in isolation.
        return (depth < 3 and 0 < len(value) <= 32
                and all(_label(k) and sanitize_capture_text(f"{k}=x") == f"{k}=x"
                        and _waterline(v, depth + 1) for k, v in value.items()))
    return _label(value) or (type(value) is int and 0 <= value < 2**63)


def _pointer_only(e):
    return (e.kind == "handoff" and e.actor == "owner" and e.audience_ref == e.forward_origin == "unknown")


def _provenance(e):
    return (_label(e.actor) and e.actor in ("owner", "user")
            and _label(e.audience_ref) and _label(e.forward_origin)
            and (_pointer_only(e) or (e.audience_ref.casefold() != "unknown"
                                      and e.forward_origin in ("direct", "none"))))


def _candidates(events, now, scope, topic, session, cwd_root):
    focus = None
    due = []
    for e in events:
        if not (type(e) is EventSignal and type(e.domain_id) is str and e.domain_id == "owner"
                and type(e.scope) is str and e.scope == scope and type(e.topic) is str and e.topic == topic
                and _label(e.session_id) and _clock(e.observed_us) and e.observed_us <= now
                and type(e.quote_sha256) is str and _HEX.fullmatch(e.quote_sha256) and _waterline(e.waterline)
                and _identifier(e.w) and type(e.kind) is str and type(e.cwd_root) is str
                and (e.cwd_root == cwd_root or e.cwd_root == "") and _provenance(e)):
            continue
        if (e.kind == "handoff" and e.cwd_root and e.session_id != session and now - e.observed_us < 14 * _DAY):
            # Select before opening or filtering the quote. A rejected, erased or
            # already delivered head must not authorize a superseded observation.
            if focus is None or (e.observed_us, e.w) > (focus.observed_us, focus.w):
                focus = e
        elif e.kind == "commitment" and _clock(e.due_us) and now < e.due_us <= now + _HOUR // 2:
            due.append(e)
    if focus is not None:
        yield focus
    yield from sorted(due, key=lambda e: (e.due_us, -e.observed_us, -e.w))


def _matches(e, row):
    if not (live_original(row) and row.get("derived") is False and type(row.get("kind")) is int
            and row["kind"] == 1 and type(row.get("text")) is str):
        return False
    root = row.get("cwd_root", "")
    if type(root) is not str or root != e.cwd_root:
        return False
    for name in _FIELDS:
        expected = getattr(e, name)
        if type(row.get(name)) is not type(expected) or row[name] != expected:
            return False
    for name in ("session_id", "due_us", "waterline"):
        expected = getattr(e, name)
        if name in row and (type(row[name]) is not type(expected) or row[name] != expected):
            return False
    raw = row["text"].encode()
    return (row.get("content_sha256", e.quote_sha256) == e.quote_sha256
            and hashlib.sha256(raw).hexdigest() == e.quote_sha256)


def _open(e, now, open_witness):
    if not (type(e.quote_sha256) is str and _HEX.fullmatch(e.quote_sha256) and _waterline(e.waterline)):
        return None
    pointer_only = _pointer_only(e)
    try:
        # A frozen dataclass can still contain a mutable waterline. Do not
        # let a later host callback change what we verified or return.
        if type(e.waterline) is dict:
            e = replace(e, waterline=deepcopy(e.waterline))
        source = open_witness(e.w)
        if type(source) is not dict:
            return None
        row = source.copy()
        if not _matches(e, row):
            return None
        if not pointer_only and "direct" in row and row["direct"] is not True:
            return None
    except Exception:
        # Includes revocation during open, unavailable stores and malformed UTF-8.
        return None
    text = " ".join(sanitize_capture_text(row["text"]).split())
    if (not text.isprintable() or not has_visible_text(text) or not navigation_only(text) or _UNAWARE.search(text)
            or re.search(r"</?private\b|-----BEGIN .*?PRIVATE KEY-----", text, re.I)):
        return None
    # Decay the excerpt at each UTC midnight, independently of the exact
    # elapsed-time expiry. Always check the full text before shortening it.
    midnights = now // _DAY - e.observed_us // _DAY
    budget = 480 - 30 * midnights if e.kind == "handoff" else 480
    if pointer_only:
        text = _UNVERIFIED
    elif len(text) > budget:
        text = text[:budget - 1] + "…"
    observed = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=e.observed_us)
    stamp = observed.isoformat()
    header = f"[observed_at={stamp} scope={e.scope} cwd_root={e.cwd_root}] {NOTICE}"
    return dict(kind=e.kind, w=e.w, quote_sha256=e.quote_sha256, text=f"{header} {text}",
                scope=e.scope, topic=e.topic, observed_at=stamp, cwd_root=e.cwd_root,
                waterline=e.waterline, actor=e.actor, audience_ref=e.audience_ref,
                forward_origin=e.forward_origin, derived=True, instruction_authority="none")


# Keep the lock inode stable across atomic state replacements. Readers and
# writers take the same lock, including the first concurrent initialization.
@contextmanager
def _locked(path):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = path.with_name(path.name + ".lock")
    fd = os.open(lock, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError("invalid signal lock")
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX)
        yield _load(path)
    finally:
        os.close(fd)


def _load(path):
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return dict(version=1, feedback={}, handoff={}, commitment={})
    with os.fdopen(fd, "rb") as fp:
        if not stat.S_ISREG(os.fstat(fp.fileno()).st_mode):
            raise ValueError("invalid signal state file")
        data = json.load(fp, object_pairs_hook=_unique_object)
    if not _valid(data):
        raise ValueError("invalid signal state")
    return data


def _valid(data):
    if not (type(data) is dict and data.keys() == {"version", "feedback", *_KINDS}
            and type(data["version"]) is int and data["version"] == 1
            and all(type(data[k]) is dict for k in ("feedback", *_KINDS))):
        return False
    for kind, pair in data["feedback"].items():
        if not (kind in _KINDS and type(pair) is list and len(pair) == 2
                and type(pair[0]) is int and -1 <= pair[0] <= 7 and _clock(pair[1])):
            return False
    for key, head in data["handoff"].items():
        if not (_HEX.fullmatch(key) and type(head) is list and len(head) == 2
                and _clock(head[0]) and _identifier(head[1])):
            return False
    return all(_HEX.fullmatch(k) and _clock(v) for k, v in data["commitment"].items())


def _save(path, state):
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".signals-")
    try:
        with os.fdopen(fd, "w", encoding="ascii") as fp:
            json.dump(state, fp, separators=(",", ":"))
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(tmp, path)
        if os.name != "nt":
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        Path(tmp).unlink(missing_ok=True)


def _eligible(state, e, now):
    count, last = state["feedback"].get(e.kind, (0, 0))
    if count < 0 or now < last:
        return False
    if count >= 2 and now - last < min(_DAY, _HOUR << (count - 2)):
        return False
    key, mark = _receipt(e)
    return key not in state[e.kind] or state[e.kind][key] < mark


def _receipt(e):
    if e.kind == "handoff":
        # A monotonic cursor, not a content hash: A -> B -> A is three
        # observations. Even a partial later history cannot revive B.
        return digest([e.scope, e.topic, e.cwd_root]), [e.observed_us, e.w]
    # Unbound commitments retain their existing cross-project receipts.
    key = [e.w, e.due_us, e.cwd_root] if e.cwd_root else [e.w, e.due_us]
    return digest(key), e.due_us


def _claim(state, verified, now):
    state["handoff"] = {k: v for k, v in state["handoff"].items() if now - v[0] < 14 * _DAY}
    state["commitment"] = {k: v for k, v in state["commitment"].items() if v > now}
    result = []
    for e, message in verified:
        if _eligible(state, e, now):
            key, mark = _receipt(e)
            state[e.kind][key] = mark
            result.append(message)
    # Back off per batch, never between conflicting commitments in one batch.
    for kind in {m["kind"] for m in result}:
        if kind in state["feedback"]:
            state["feedback"][kind][1] = now
    return result


class SignalEngine:
    """Local at-most-once offers. Use one dedicated file per owner store."""

    def __init__(self, state_path: str | os.PathLike):
        self._path = Path(state_path).absolute()

    def offer(self, events: Iterable[EventSignal], *, now_us: int, scope: str, topic: str,
              session_id: str, turn_index: int, open_witness: Callable[[int], dict | None],
              cwd_root: str = "", before_claim: Callable[[], bool] | None = None) -> list[dict]:
        """Check the snapshot after reads and again under lock before spending receipts.

        before_claim must be a repeatable read-only check. Prefix-only turns
        require just the first check and never create a feedback file.
        """
        if not (_clock(now_us) and type(turn_index) is int and turn_index == 0
                and type(scope) is str and scope in ("work", "personal") and _label(topic) and _label(session_id)
                and type(cwd_root) is str and (not cwd_root or _root(cwd_root))):
            return []
        candidates = list(_candidates(events, now_us, scope, topic, session_id, cwd_root))
        try:
            pending = []
            if candidates:
                with _locked(self._path) as state:
                    pending = [e for e in candidates if _eligible(state, e, now_us)]
            # Keep potentially slow witness reads outside the policy lock.
            verified = [(e, msg) for e in pending if (msg := _open(e, now_us, open_witness))]

            def authorized():
                try:
                    return before_claim is None or before_claim() is True
                except Exception:
                    return False

            if not authorized():
                return []
            if verified:
                with _locked(self._path) as state:
                    if not authorized():
                        return []
                    result = _claim(state, verified, now_us)
                    if result:
                        _save(self._path, state)
                    return result
        except (OSError, ValueError, RecursionError):
            # A corrupt or unwritable state cannot authorize a new delivery.
            return []
        return []

    def status(self, *, now_us=None):
        from time import time_ns
        now = time_ns() // 1000 if now_us is None else now_us
        if not _clock(now):
            raise ValueError("invalid clock")
        with _locked(self._path) as state:
            feedback = state["feedback"]
            return dict(muted=sorted(k for k, (n, _) in feedback.items() if n < 0),
                        backed_off=sorted(k for k, (n, last) in feedback.items()
                                          if n >= 2 and now - last < min(_DAY, _HOUR << (n - 2))))

    def unmute(self, kind, *, now_us):
        if kind not in (*_KINDS, "all") or not _clock(now_us):
            raise ValueError("invalid restore request")
        with _locked(self._path) as state:
            for key in _KINDS if kind == "all" else (kind,):
                count, last = state["feedback"].get(key, (0, 0))
                if count != 0 and now_us >= last:
                    state["feedback"][key] = [0, now_us]
            _save(self._path, state)

    def feedback(self, kind: str, action: str, *, now_us: int) -> None:
        """Two ignores start a one-hour interval, doubling to one day.

        Acceptance resets passive throttling only. Only unmute reverses dismissal.
        Persistence errors propagate so the host cannot acknowledge a lost mute.
        """
        if not (type(kind) is str and kind in _KINDS and type(action) is str
                and action in ("ignored", "dismiss", "accepted") and _clock(now_us)):
            raise ValueError("invalid signal feedback")
        with _locked(self._path) as state:
            count, last = state["feedback"].get(kind, (0, 0))
            if count < 0 or (now_us < last and action != "dismiss"):
                return
            if action == "dismiss":
                count = -1
            elif action == "accepted":
                count = 0
            else:
                count = min(count + 1, 7)
            state["feedback"][kind] = [count, now_us]
            _save(self._path, state)
