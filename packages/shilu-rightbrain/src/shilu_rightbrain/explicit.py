"""Direct owner turns. The host pins the active session and serializes all I/O."""

from __future__ import annotations

import re
from contextlib import contextmanager
from dataclasses import dataclass
from hashlib import sha256
from secrets import token_hex
from time import monotonic, time_ns

from .episode_periods import sanitize_capture_text
from .memo import _digest, _identifier
from .signals import live_original
from .turn_zero import _FORMAT, _HABIT, Preference

_VOCAB = _FORMAT | _HABIT
_LIMIT = 1024  # one complete quote, including readback, within the native frame
_IMPERATIVE = re.compile(
    r"(?:请你?|请帮我|帮我)?(?:记住|记一下|记下来)(?: *[：:，,] *| +|(?=[我以从每默]))(.+)"
)
_ASSENT = re.compile(
    r"(?:(?:好|好的|可以|行)[，,] *)?"
    r"(?:确认(?:记住|记录|保存)?|同意(?:记住|记录|保存)?|可以(?:记住|记录|保存)?|"
    r"就这样记|记住(?:吧|这条)?|记下来(?:吧)?|记一下|记下|记|记录|批准|没问题|行|好的|好呀)[。!！]?"
)
_UNDO = re.compile(r"(?:请|帮我)?(?:忘掉|忘记|撤回|删掉)刚才那条[。!！]?")
_UNSAFE = re.compile(
    r"""["'“”‘’「」『』`<>?？]|(?:吗|么)[。!！]?$|^(?:引用|转发|示例|例如|假如|如果|他说|她说)"""
    r"|(?:别|不要|不用|取消)记|算了|当我没说|-----BEGIN|密码|密钥|私钥|令牌"
    r"|(?:pass(?:word|wd)|token|secret|api[_ -]?key|authorization|bearer)\s*(?:[=:：]|\s)",
    re.I,
)


def _safe(text):
    return (type(text) is str and text.isprintable() and len(text.encode()) <= _LIMIT
            and any(c.isalnum() for c in text) and not _UNSAFE.search(text)
            and sanitize_capture_text(text) == text)


def _preference_key(text):
    key, _, value = text.partition("=")
    return key if value in _VOCAB.get(key, ()) else None


def authority_key(row: dict) -> str:
    """Address a complete native open, including a commitment from another session.

    This is only a lookup key. Resolve it under the captured scope and subject
    "self" and verify the active witness and digest before using the quote.
    """
    if (not live_original(row) or not _digest(row.get("source")) or not _safe(row.get("text"))
            or sha256(row["text"].encode()).hexdigest() != row.get("quote_sha256")):
        raise ValueError("incomplete original")
    # The native source tag is stable across opens and random per explicit
    # import. Identical commitments never silently overwrite each other.
    return _preference_key(row["text"]) or "memory:" + row["source"]


@dataclass(frozen=True, slots=True, repr=False)
class _Head:
    w: int
    digest: str
    action: int


@dataclass(frozen=True, slots=True, repr=False)
class _Proposal:
    nonce: str
    expires: float
    text: str
    key: str | None
    snapshot: tuple[str, _Head | None]


def _owner(owner_direct):
    if owner_direct is not True:
        raise PermissionError("direct owner turn required")


class ExplicitMemory:
    """One instance per authenticated session. Only confirmed heads persist.

    guard() must authorize the captured binding, including on preference reads,
    and exclude other writers until readback or compensating erase completes.
    """

    def __init__(self, host, *, session_id, scope, namespace, guard, cwd_root=None, topic=None):
        if (type(scope) is not str or scope not in ("work", "personal")
                or (cwd_root is not None and (type(cwd_root) is not str
                                             or not re.fullmatch("[0-9a-f]{20}", cwd_root)))
                or (topic is not None and (type(topic) is not str or not topic.strip()))
                or not all(type(s) is str and s.strip() and s.isprintable()
                           for s in (session_id, namespace))
                or "," in namespace or not callable(guard)):
            raise ValueError("invalid explicit memory binding")
        self._host, self._guard = host, guard
        self._scope, self._namespace = scope, namespace
        self._meta = dict(actor="owner", audience_ref="owner", forward_origin="direct",
                          scope=scope, session_tag=sha256(session_id.encode()).hexdigest())
        if cwd_root is not None:
            self._meta["cwd_root"] = cwd_root
        if topic is not None:
            self._meta["topic_tag"] = sha256(topic.encode()).hexdigest()
        self._pending = self._last = None

    @contextmanager
    def _bound(self):
        with self._guard() as check:
            # A host may additionally provide an in-lock binding recheck.
            check = check if callable(check) else lambda: None
            yield check
            check()

    def propose(self, text, *, owner_direct=False):
        with self._bound():
            _owner(owner_direct)
            self._pending = None
            if not _safe(text):
                raise ValueError("invalid proposal")
            key = _preference_key(text)
            snapshot = self._snapshot(key)
            nonce = token_hex(24)
            self._pending = _Proposal(nonce, monotonic() + 300, text, key, snapshot)
            return dict(nonce=nonce, echo=f"要记住这条吗？{text}")

    def turn(self, text, *, owner_direct=False, nonce=None):
        with self._bound() as check:
            _owner(owner_direct)
            pending, self._pending = self._pending, None
            if type(text) is not str or not text.isprintable():
                return None
            msg = text.strip()
            if nonce is not None:
                if not _ASSENT.fullmatch(msg):
                    return None
                if (not pending or type(nonce) is not str or nonce != pending.nonce
                        or monotonic() >= pending.expires):
                    raise ValueError("expired or invalid confirmation")
                quote = pending.text
                if self._snapshot(pending.key) != pending.snapshot:
                    raise ValueError("stale proposal")
                previous = pending.snapshot[1]
            elif _UNDO.fullmatch(msg):
                return self._undo(check)
            else:
                match = _IMPERATIVE.fullmatch(msg)
                if not match or not _safe(quote := match[1].strip()):
                    return None
                key = _preference_key(quote)
                previous = self._resolve(key)[1] if key else None
            self._last = None
            return self._remember(quote, previous, check)

    def preferences(self):
        with self._bound():
            result, root = [], None
            for key in _VOCAB:
                try:
                    cursor, head, text = self._resolve(key)
                except ValueError:
                    # Never fall back to a historical proof on conflict or truncation.
                    continue
                if root is not None and root != cursor:
                    return ()
                root = cursor
                if head:
                    result.append(Preference(
                        key, text.partition("=")[2], "confirmed", "owner", self._scope,
                        head.w, head.digest, "format" if key in _FORMAT else "habit",
                    ))
            return tuple(result)

    def _address(self, key):
        return dict(scope=self._scope, subject="self", key=key)

    def _snapshot(self, key):
        if key:
            return self._resolve(key)[:2]
        # A new generic address is available only after import. Pin the
        # proposal to the store root even when there is no prior head.
        root = self._open(0)["cursor"]
        if not _digest(root):
            raise ValueError("invalid proposal snapshot")
        return root, None

    def _proof(self, row):
        key = authority_key(row)
        if not (
            _identifier(row.get("w"))
            and type(row.get("kind")) is int and row["kind"] == 1
            and row.get("derived") is False and row.get("namespace") == self._namespace
            and row.get("scope", self._scope) == self._scope
            and row.get("actor") == "owner" and row.get("audience") == ["owner"]
            and row.get("forward_origin") == "direct"
        ):
            raise ValueError("invalid explicit witness")
        return key

    def _resolve(self, key):
        frame = self._host.internal("resolve", **self._address(key),
                                    namespaces=[self._namespace], length=_LIMIT)
        root, rows = frame["cursor"], frame["evidence"]
        if (not _digest(root) or frame["conflict"] is not False
                or type(frame["unknown_after_erasure"]) is not bool):
            raise ValueError("ambiguous authority")
        if not rows:
            reason = ("blocked_by_policy_or_conflict" if frame["unknown_after_erasure"]
                      else "no_evidence")
            if rows == [] and frame["reason"] == reason:
                return root, None, None
        if (len(rows) != 1 or frame["reason"] is not None
                or frame["unknown_after_erasure"] is not False):
            raise ValueError("incomplete authority")
        row = rows[0]
        if (not _identifier(row.get("action")) or row.get("instruction_authority") != "explicit"
                or row.get("challenged") is not False or not _identifier(row.get("authority"))
                or self._proof(row) != key):
            raise ValueError("invalid authority")
        return root, _Head(row["w"], row["quote_sha256"], row["action"]), row["text"]

    def _open(self, w):
        return self._host.internal("open", witness=w, namespaces=[self._namespace], length=_LIMIT)

    def _import_one(self, text, check):
        row = dict(namespace=self._namespace, source=token_hex(24), logical=token_hex(24),
                   text=text, observed_us=time_ns() // 1000, kind=1, access="local",
                   private_meta=self._meta.copy())
        # An identical source/version recovers a lost or partial receipt.
        for retry in (False, True):
            check()
            try:
                receipt = self._host.import_jsonl([row])
                logical, = receipt["logical_tags"]
                w, = receipt["witness_ids"]
                if not _digest(logical) or not _identifier(w):
                    raise ValueError("invalid import receipt")
            except (TimeoutError, RuntimeError, KeyError, TypeError, ValueError):
                if retry:
                    raise
                continue
            if not retry and receipt.get("inserted") != 1:
                raise ValueError("unexpected existing import")
            return logical, w

    def _remember(self, text, previous, check):
        logical, w = self._import_one(text, check)
        try:
            opened = self._open(w)
            proof, = opened["evidence"]
            key = self._proof(proof)
            if (opened["reason"] is not None or proof["w"] != w or proof["text"] != text
                    or proof.get("scope") != self._scope
                    or proof.get("cwd_root") != self._meta.get("cwd_root")
                    or opened["unknown_after_erasure"] is not False):
                raise ValueError("import readback failed")
            args = dict(**self._address(key), witness=w, op="ASSERT", expected_head_w=0)
            if previous:
                args.update(op="SUPERSEDE", target=previous.action, expected_head_w=previous.w,
                            expected_sha256=previous.digest)
            check()
        except Exception:
            self._erase(logical, w, check)
            raise

        # From dispatch onward the action may already be durable. A failed
        # read cannot distinguish a rejected write from a lost acknowledgement.
        try:
            action = self._host.remember(args)["action"]
        except Exception:
            check()
            _, current, confirmed = self._resolve(key)
            if not current or current.w != w:
                # A missing head after SUPERSEDE is ambiguous. Only the old
                # head still being active proves the replacement did not land.
                if previous is None or current == previous:
                    self._erase(logical, w, check)
                raise
            action = current.action
        else:
            try:
                _, current, confirmed = self._resolve(key)
            except (TimeoutError, RuntimeError):
                check()
                _, current, confirmed = self._resolve(key)
            if not current and not previous:
                self._erase(logical, w, check)
        head = _Head(w, sha256(text.encode()).hexdigest(), action)
        if not _identifier(action) or current != head or confirmed != text:
            raise ValueError("authority readback failed")
        self._last = key, head, logical
        return dict(action="remember", echo=f"已记住：{text}（说“忘掉刚才那条”可撤回）",
                    w=w, quote_sha256=head.digest, key=key)

    def _erase(self, logical, w, check):
        check()
        plan = self._host.forget(logical)
        match = re.fullmatch(r"targets=1 plan=([0-9a-f]{64})\n?", plan)
        if not match:
            raise ValueError("unsafe erasure plan")
        check()
        receipt = self._host.forget(logical, expected=match[1])
        if not receipt.startswith(f"targets=1 plan={match[1]}\nrevoked seq="):
            raise ValueError("erasure not acknowledged")
        frame = self._open(w)
        if frame["evidence"] != [] or frame["reason"] != "blocked_by_policy_or_conflict":
            raise ValueError("erasure readback failed")

    def _undo(self, bound):
        last, self._last = self._last, None
        if not last:
            raise ValueError("no current write to undo")
        key, head, logical = last

        def check():
            _, current, _ = self._resolve(key)
            if current != head:
                raise ValueError("stale undo")
            bound()

        self._erase(logical, head.w, check)
        if self._resolve(key)[1] is not None:
            raise ValueError("authority still active")
        return dict(action="undo", echo="已忘掉刚才那条。", w=head.w,
                    quote_sha256=head.digest, key=key)
