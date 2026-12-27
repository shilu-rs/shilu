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
from .hygiene_filters import filter_for_rightbrain
from .incognito import is_incognito_turn
from .operators import OperatorInput, Rejection

def _utf8_truncate(text: str, max_bytes: int) -> str:
    return text.encode()[:max_bytes].decode(errors="ignore")

def parse_timestamp_us(value, *, packet=False) -> int | None:
    """Memo integers are microseconds; legacy packet numbers may be seconds."""
    if value is None or (not packet and isinstance(value,int)):
        return value
    if packet and isinstance(value,(int,float)):
        n=int(value)
        return (n if abs(n)>=10**14 else n*1_000_000) or None
    if not (raw := str(value).strip()):
        return None
    if not packet and raw.isdigit():
        n=int(raw)
        return n*1_000_000 if n<10**10 else n
    try:
        dt=datetime.fromisoformat(raw.replace("Z","+00:00"))
        if not packet and dt.tzinfo is None:
            dt=dt.replace(tzinfo=UTC)
        return int(dt.timestamp()*1_000_000)
    except ValueError:
        if not packet:
            raise
        return None

_CHAT_ENVELOPE_RE = re.compile(r"^(?:\[[^\]]{1,140}\]\s*:?\s*|(?:USER|ASSISTANT|SYSTEM|OWNER)\s*:\s*)+", re.IGNORECASE)
_CHAT_FILLER_RE = re.compile(
    r"^(?:(?:hey|hi|hello|hmm+|uh+|um+|well|so|ok(?:ay)?|thanks|thank you|sure|great|awesome|alright|got it)\b[\s,!.:;-]*)+",
    re.IGNORECASE)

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
    rule_id: str = ""
    previous_card: str = ""
    explicit_delete: bool = False

    def metadata(self) -> dict:
        r = self.request
        meta = {"w": r.w, "occurred_us": r.occurred_us, "namespace": self.namespace,
                "actor": r.actor, "audience_ref": r.audience_ref, "forward_origin": r.forward_origin,
                "content_sha256": self.content_sha256, "quote_sha256": self.content_sha256,
                "derived": True, "instruction_authority": "none"}
        projected = hashlib.sha256(r.text.encode()).hexdigest()
        if projected != self.content_sha256:
            meta["projection_sha256"] = projected
        return meta

    def verified(self, client: MemoClient) -> bool:
        # Verify the canonical digest under the store grant before dispatch. Local hashes alone are insufficient.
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
        return (isinstance(rows, list) and len(rows) == 1 and isinstance(rows[0], dict)
                and rows[0].get("w") == self.request.w and rows[0].get("derived") is False
                and rows[0].get("namespace") == self.namespace and rows[0].get("quote_sha256") == self.content_sha256)

def has_visible_text(text: str) -> bool:
    return bool(re.sub(r"\[REDACTED:[^\]]*\]", "", text).strip())

def _project(row, text):
    """Never trust a second, unhashed content field alongside the canonical text."""
    role = row.get("role") or row.get("actor")
    if role == "owner":
        role = "user"
    kind = row.get("type")
    if role not in ("user", "assistant", "system", "developer", "tool", "function",
                    "tool_output", "tool_result", "function_call_output", "tool_call", "function_call", "tool_use"):
        if not kind and not row.get("host_injected"):
            return text
        role = None
    content = text
    if text.startswith(("[", "{")):
        try:
            value = json.loads(text)
        except (ValueError, RecursionError):
            value = None
        if isinstance(value, list) and value and all(isinstance(b, dict) and "type" in b for b in value):
            content = value
        elif isinstance(value, dict) and value.get("type") in ("tool_use", "tool_call", "function_call",
                                                               "function_call_output", "tool_output", "tool_result"):
            content = [value]
    turn = dict(role=role, content=content, type=kind, host_injected=row.get("host_injected"))
    if role in ("tool_use", "tool_call", "function_call") or kind in ("tool_use", "tool_call", "function_call"):
        if not isinstance(content, list) or len(content) != 1:
            return ""
        if content[0].get("type") not in ("tool_use", "tool_call", "function_call"):
            return ""
        turn = dict(content[0], role="assistant", host_injected=row.get("host_injected"))
    projected = filter_for_rightbrain(turn)
    if not projected or is_incognito_turn(projected["content"]):
        return ""
    # Attachments remain external references, never words attributed to the speaker.
    lines = [projected["content"]]
    lines.extend("[tool] " + encode(call) for call in projected["tool_calls"])
    return sanitize_capture_text("\n".join(lines)).strip()


def prepare(row: Mapping[str, Any], session: str, client: MemoClient, config: RightBrainConfig) -> Source | Rejection:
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
    text = _project(row, sanitize_capture_text(raw).strip())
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
    request = OperatorInput(row["w"], text, item["occurred_us"], *provenance)
    if row.get("card_type") == "rule":
        rule_id = row.get("rule_id", row.get("source") or str(row["w"]))
        previous, delete = row.get("previous_card", ""), row.get("explicit_delete", False)
        if not (isinstance(rule_id, str) and rule_id.strip() and isinstance(previous, str) and type(delete) is bool):
            return Rejection.INVALID
        return Source(request, session, ns, sha, rule_id, previous, delete)
    return Source(request, session, ns, sha)

class MemoReuse:
    """Run-local lookup. Never assume the first visible page is the whole store."""

    def __init__(self, client: MemoClient, version: str, scope: str):
        self.client, self.version = client, version
        self.scope, latest = scope, client.view(limit=100)["items"]
        self.full = len(latest) == 100
        self.visible = {(m["theta"], self._ids(m)): m for m in latest}

    @staticmethod
    def _ids(item: dict) -> tuple[int, ...]:
        return tuple(sorted(p["w"] for p in item["proof"]))

    def theta(self, kind: str, *params: str) -> str:
        return digest(["consolidation/v1", self.version, self.scope, kind, *params])

    def lookup(self, theta: str, kind: str, proof: dict[int, str], key: str) -> dict | None:
        if (cached := self.visible.get((theta, tuple(sorted(proof))))):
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

    def rule_key(self, src):
        return digest(["rule", self.scope, src.namespace, src.rule_id])

    def previous_rule(self, src):
        """Newest grant-visible version, even after changing operator strategy."""
        key = self.rule_key(src)
        rows = self.client.view(key, limit=100)["items"] if self.full else self.visible.values()
        for row in sorted(rows, key=lambda r: r["memo_id"], reverse=True):
            if row["result_kind"] != "summary":
                continue
            try:
                data = json.loads(row["text"])
            except (ValueError, RecursionError):
                continue
            if isinstance(data, dict) and data.get("rule_key") == key and isinstance(data.get("summary"), str):
                return data["summary"]
        return ""

    def no_signal(self, src: Source, *, commit: bool = False) -> bool:
        """A sealed no-signal receipt only authorizes navigation cache reuse."""
        w, theta = src.request.w, self.theta("navigation", "no_signal")
        if src.rule_id:
            if not src.explicit_delete:
                return False
            theta = self.theta("navigation", "rule-delete/v1", self.rule_key(src))
        key = digest([theta, src.metadata()])
        payload = encode({"operator_decision": "no_signal", "operator_key": key})
        if commit:
            self.client.seal(theta, "navigation", [w], payload)
            return True
        hit = self.lookup(theta, "navigation", {w: src.content_sha256}, key)
        return hit is not None and hit["text"] == payload

    def summary(self, src: Source, value: str | None = None) -> str | None:
        meta, theta = src.metadata(), self.theta("summary")
        if src.rule_id:
            meta.update(rule_key=self.rule_key(src), strategy="rule/v1", explicit_delete=src.explicit_delete)
            theta = self.theta("summary", meta["strategy"], meta["rule_key"], str(src.explicit_delete))
        key = digest([theta, meta])
        meta["operator_key"] = key
        w = src.request.w
        if value is not None:
            self.client.seal(theta, "summary", [w], encode(dict(meta, summary=value)))
            return value
        if (hit := self.lookup(theta, "summary", {w: src.content_sha256}, key)):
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
