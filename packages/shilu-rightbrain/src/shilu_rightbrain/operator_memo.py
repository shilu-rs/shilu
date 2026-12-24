"""Prepare checked, local inputs and reuse only grant-checked M1b results."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from .config import RightBrainConfig
from .privacy import _attribution, audience_reference, is_excluded_witness, sanitize_evidence as sanitize_capture_text
from .memo import MemoClient
from .operators import OperatorInput, Rejection


def _utf8_truncate(text: str, max_bytes: int) -> str:
    return text.encode()[:max_bytes].decode(errors="ignore")


def parse_timestamp_us(value: int | str | None) -> int | None:
    """Parse an integer microsecond timestamp or ISO-8601 date/datetime string into UTC microseconds."""
    if value is None or isinstance(value, int):
        return value
    raw = str(value).strip()
    if not raw:
        return None
    if raw.isdigit():
        num = int(raw)
        return num * 1_000_000 if num < 10_000_000_000 else num
    iso = raw.replace("Z", "+00:00")
    dt = datetime.fromisoformat(iso)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return int(dt.timestamp() * 1_000_000)


_CHAT_ENVELOPE_RE = re.compile(
    r"^(?:\[[^\]]{1,140}\]\s*:?\s*|(?:USER|ASSISTANT|SYSTEM|OWNER)\s*:\s*)+", re.IGNORECASE,
)
_CHAT_FILLER_RE = re.compile(
    r"^(?:(?:hey|hi|hello|hmm+|uh+|um+|well|so|ok(?:ay)?|thanks|thank you|sure|great|awesome|alright|got it)\b[\s,!.:;-]*)+",
    re.IGNORECASE,
)


def _extract_event_label(text: str, max_bytes: int = 120) -> str:
    cleaned = re.sub(r"\s+", " ", sanitize_capture_text(str(text or ""))).strip()
    no_env = _CHAT_ENVELOPE_RE.sub("", cleaned).strip()
    stripped = _CHAT_FILLER_RE.sub("", no_env).strip()
    return _utf8_truncate(stripped or no_env, max_bytes)


def _normalize_witness(raw: Mapping[str, Any]) -> dict[str, Any] | None:
    w = raw.get("w", raw.get("witness_id"))
    if w is None or str(w).strip() == "":
        return None
    occ = raw.get("occurred_from", raw.get("occurred_us"))
    if occ in (None, 0, ""):
        occ = raw.get("observed_us")
    try:
        ts = parse_timestamp_us(occ)
    except ValueError:
        return None
    if ts is None or ts == 0:
        return None
    text = str(raw.get("text") or raw.get("content") or raw.get("excerpt") or "").strip()
    quote_sha = str(raw.get("quote_sha256") or "").strip()
    return dict(w=str(w), quote_sha256=quote_sha or hashlib.sha256(text.encode()).hexdigest(),
                occurred_us=ts, text=text, actor=_attribution(raw.get("actor")),
                audience_ref=audience_reference(raw), forward_origin=_attribution(raw.get("forward_origin")))


def encode(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest(data: Any) -> str:
    return hashlib.sha256(encode(data).encode()).hexdigest()


@dataclass(frozen=True, slots=True, repr=False)
class Source:
    request: OperatorInput
    session: str
    namespace: str
    content_sha256: str

    def metadata(self) -> dict:
        r = self.request
        return {
            "w": r.w, "occurred_us": r.occurred_us, "namespace": self.namespace,
            "actor": r.actor, "audience_ref": r.audience_ref, "forward_origin": r.forward_origin,
            "content_sha256": self.content_sha256, "quote_sha256": self.content_sha256,
            "derived": True, "instruction_authority": "none",
        }

    def verified(self, client: MemoClient) -> bool:
        # Read a bounded prefix to check the canonical full-quote hash before
        # dispatch. A claimed namespace or a locally self-consistent hash alone
        # does not establish that the evidence belongs to this store.
        result = client._run("open", str(self.request.w), "--length", "4")
        rows = result.get("evidence")
        if isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict) and rows[0].get("capture"):
            # Never dispatch a split capture on a one-witness assertion.
            from ._query_session import _Session, EvidenceChanged

            class Host:
                def internal(self, op, **kwargs):
                    return client._run(op, "--json", "-", payload=kwargs)

            session = _Session(Host(), [self.namespace], None)
            session.stamp = tuple(result.get(k) for k in ("cursor", "revocation_epoch", "searchable_s"))
            try:
                rows = session.open([self.request.w])
            except EvidenceChanged:
                return False
        return (
            isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict)
            and rows[0].get("w") == self.request.w and rows[0].get("derived") is False
            and rows[0].get("namespace") == self.namespace and rows[0].get("quote_sha256") == self.content_sha256
        )


def has_visible_text(text: str) -> bool:
    return bool(re.sub(r"\[REDACTED:[^\]]*\]", "", text).strip())


def prepare(row: Mapping[str, Any], session: str, client: MemoClient,
            config: RightBrainConfig) -> Source | Rejection:
    ns = row.get("namespace")
    if ns not in client.namespaces:
        return Rejection.OUT_OF_SCOPE
    try:
        config.validate_namespace(ns)
    except PermissionError:
        return Rejection.OUT_OF_SCOPE
    if is_excluded_witness(row, config):
        return Rejection.EXCLUDED
    raw = row.get("text")
    if not isinstance(raw, str) or row.get("derived") is not False:
        return Rejection.INVALID
    sha = hashlib.sha256(raw.encode()).hexdigest()
    if sha != row.get("quote_sha256") or sha != row.get("content_sha256", sha):
        return Rejection.INVALID
    text = sanitize_capture_text(raw).strip()
    if not has_visible_text(text):
        return Rejection.PRIVATE
    try:
        item = _normalize_witness(row)
        if item is None:
            return Rejection.INVALID
        datetime.fromtimestamp(item["occurred_us"] / 1_000_000, UTC)
    except (ValueError, OSError, OverflowError):
        return Rejection.INVALID
    provenance = [item[name] for name in ("actor", "audience_ref", "forward_origin")]
    if any(not v.isprintable() or len(encode(v).encode()) > 130 for v in provenance):
        return Rejection.INVALID
    return Source(OperatorInput(row["w"], text, item["occurred_us"], *provenance), session, ns, sha)


class MemoReuse:
    """Run-local lookup. Never assume the first visible page is the whole store."""

    def __init__(self, client: MemoClient, version: str, scope: str):
        self.client = client
        self.version = version
        self.scope = scope
        latest = client.view(limit=100)["items"]
        self.full = len(latest) == 100
        self.visible = {(m["theta"], self._ids(m)): m for m in latest}

    @staticmethod
    def _ids(item: dict) -> tuple[int, ...]:
        return tuple(sorted(p["w"] for p in item["proof"]))

    def theta(self, kind: str, *params: str) -> str:
        return digest(["consolidation/v1", self.version, self.scope, kind, *params])

    def lookup(self, theta: str, kind: str, proof: dict[int, str], key: str) -> dict | None:
        cached = self.visible.get((theta, tuple(sorted(proof))))
        if cached:
            candidates = [cached]
        elif self.full:
            candidates = self.client.view(key, limit=100)["items"]
        else:
            return None
        for row in candidates:
            if (row["theta"] == theta and row["result_kind"] == kind
                    and {p["w"]: p["quote_sha256"] for p in row["proof"]} == proof):
                return row
        return None

    def no_signal(self, src: Source, *, commit: bool = False) -> bool:
        """Cache a negative operator result under its own typed navigation key.

        The ledger receipt is for accepting a sealed navigation record. It
        does not confer authority on the model's decision or the source.
        """
        w = src.request.w
        theta = self.theta("navigation", "no_signal")
        key = digest([theta, src.metadata()])
        payload = encode({"operator_decision": "no_signal", "operator_key": key})
        if commit:
            self.client.seal(theta, "navigation", [w], payload)
            return True
        hit = self.lookup(theta, "navigation", {w: src.content_sha256}, key)
        return hit is not None and hit["text"] == payload

    def summary(self, src: Source, value: str | None = None) -> str | None:
        meta = src.metadata()
        theta = self.theta("summary")
        key = digest([theta, meta])
        meta["operator_key"] = key
        w = src.request.w
        if value is not None:
            self.client.seal(theta, "summary", [w], encode(dict(meta, summary=value)))
            return value
        hit = self.lookup(theta, "summary", {w: src.content_sha256}, key)
        if hit:
            try:
                data = json.loads(hit["text"])
            except (ValueError, RecursionError):
                return None
            if isinstance(data, dict):
                text = data.pop("summary", None)
                if (data == meta and isinstance(text, str) and has_visible_text(text)
                        and len(text.encode()) <= 4096 and sanitize_capture_text(text) == text):
                    return text
        return None

    def episode(self, card: dict, proof: dict[int, str], before_write: Callable[[], None]) -> tuple[int, bool]:
        kind = "episode_rollup"
        theta = self.theta(kind, card["granularity"], card["period_key"])
        key = digest([theta, card])
        text = encode(dict(card, operator_key=key))
        hit = self.lookup(theta, kind, proof, key)
        if hit and hit["text"] == text:
            return hit["memo_id"], False
        before_write()
        receipt = self.client.seal(theta, kind, list(proof), text)
        return receipt["memo_id"], True
