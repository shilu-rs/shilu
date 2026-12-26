"""One read-only reconsideration at a native Stop boundary. No background writes."""

import os
import re
import stat
from pathlib import Path
from queue import Empty, Queue
from threading import Thread
from time import monotonic
from .incognito import is_incognito_turn
from ._validation import decode_unique
from .precedents import Candidate, check_precedents

_PROPOSE = re.compile(
    r"(?:建议|推荐|方案[一二三AB\d]?|决定|优先考虑|架构选择|\b(?:recommend|propose|adopt|option [a-z])\b)\s*[：:，,]?\s*(?:重新|我们|引入|采用|启用|增加|使用|考虑|用|做|把|实施|将|再次|尝试|选择|切换到|the |using |to )*",
    re.I)
_NEG = re.compile(r"淘汰|停用|证伪|废弃|止损|否决|失败|教训|\b(?:deprecated|failed|falsified|rejected|ruled out|lesson|pitfall)\b", re.I)
_REPLY = re.compile(
    r"新前提[：:]\s*\S+|此前.{0,16}(?:失败|否决|证伪)|(?:已|曾)(?:淘汰|否决|证伪)|new premise:\s*\S+|previously (?:failed|rejected)", re.I)

def _last(path, root):
    if not root:
        return {}
    root = Path(root)
    if (not root.is_absolute() or root.resolve(strict=True) != root or not path.is_absolute()
            or not path.is_relative_to(root) or ".." in path.parts or path.resolve(strict=True) != path
            or path.suffix != ".jsonl"):
        return {}
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        return {}
    with path.open("rb") as f:
        if not os.path.samestat(info, os.fstat(f.fileno())):
            return {}
        f.seek(max(0, info.st_size - 131072))
        lines = f.read(131072).splitlines()
    if info.st_size>131072:
        lines=lines[1:]
    for line in reversed(lines):
        row = decode_unique(line)
        if row.get("type") in ("USER_INPUT", "user"):
            return {}
        if row.get("type") in ("PLANNER_RESPONSE", "assistant") or row.get("role") == "assistant":
            return row
    return {}

def _draft(host, payload, root):
    if host != "agy" and payload.get("last_assistant_message"):
        return payload["last_assistant_message"]
    path = Path(payload["transcriptPath" if host == "agy" else "transcript_path"])
    row = _last(path, root)
    if host == "agy":
        if path.name not in ("transcript.jsonl", "transcript_full.jsonl"):
            return ""
        if row.get("truncated_fields"):
            full = _last(path.with_name("transcript_full.jsonl"), root)
            if any(full.get(k) != row.get(k) for k in ("id", "step_index", "created_at") if k in row):
                return ""
            row = full
        if row.get("type") != "PLANNER_RESPONSE":
            return ""
    msg = row.get("message", row)
    if row.get("truncated_fields") or msg.get("tool_calls") or msg.get("role") == "user":
        return ""
    value = msg.get("content", "")
    if isinstance(value, list):
        if any(b.get("type") not in ("text", "output_text") for b in value):
            return ""
        return "\n".join(b["text"] for b in value)
    return value

def proposals(text):
    for clause in re.split(r"[。；;！？!?\n]|(?<=[.])\s+|,?\s+but\s+|(?:但是|不过|另外|同时|但我)", text, flags=re.I):
        matches = list(_PROPOSE.finditer(clause))
        for i, match in enumerate(matches):
            before = clause[: match.start()]
            if re.search(r"不|别|未|禁止|避免|(?:\bnot|never|don['’]t|wouldn['’]t|cannot|shouldn['’]t)\s*$", before[-16:], re.I):
                continue
            segment = clause[match.end() : matches[i + 1].start() if i + 1 < len(matches) else None]
            if _REPLY.search(segment) or re.match(r"(?:not |against |avoid |不要|不再)", segment, re.I):
                continue
            for part in re.split(r"、|\s+(?:and|or)\s+", segment, flags=re.I):
                fragment = re.split(r"[，,.：:]|(?:作为|以便|用于|解决|提升|降低|进行)", part, 1)[0].strip(" *" + chr(96))
                words = re.findall(r"[一-鿿]{4,}|[a-zA-Z][a-zA-Z0-9-]{2,}", fragment)
                if not words or not 3 <= len(fragment) <= 100:
                    continue
                mechanism = ((words[0][:4], words[0][:6]) if re.match("[一-鿿]", words[0]) else (" ".join(words[:2]),))
                yield Candidate(fragment, mechanism=tuple(dict.fromkeys(mechanism)))

def _reason(text, candidate, hit, authority):
    label = hit["label"]
    if re.search(re.escape(label) + r"(?![\w-])", text) or hit.get("id") and hit["id"] in text:
        return None
    for clause in re.split(r"[。；;\n]|(?=[①-⑳])", hit["text"]):
        if not _NEG.search(clause) and authority != "challenged":
            continue
        if not any(term in clause.casefold() for term in candidate.views()[0] + candidate.views()[1]):
            continue
        if not re.fullmatch(r"w=[1-9]\d{0,18}|D-\d{8}-\d{1,8}@[a-f0-9]{12}#L[1-9]\d*", label):
            continue
        return f"请复核先例 {label}（{authority}），核对适用条件，说明新前提或修订建议。"
    return None

def stop(host, payload, *, admit, timeout=1.5):
    """admit returns trusted host options or None. No work is done for a retry."""
    if not isinstance(payload, dict) or host not in ("agy", "codex", "claude"):
        return {}
    if host == "agy":
        if (payload.get("hookEventName") != "Stop" or payload.get("terminationReason") != "NO_TOOL_CALL"
                or payload.get("continuationActive") is not False):
            return {}
    elif payload.get("hook_event_name") != "Stop" or payload.get("stop_hook_active") is not False:
        return {}
    if any(payload.get(k) for k in ("incognito", "incognito_active", "is_incognito", "is_subagent", "is_delegated",
           "isSubagent", "isDelegated", "parent_session_id", "error", "interrupted")):
        return {}
    deadline, result = monotonic() + min(timeout, 1.45), Queue(maxsize=1)

    def inspect():
        config = admit(host, payload, deadline)
        if not config or config.get("incognito", False) is not False or monotonic() >= deadline:
            return {}
        draft = _draft(host, payload, config.get("transcript_root"))
        if not isinstance(draft, str) or not 12 <= len(draft) <= 32768:
            return {}
        candidates = list(dict.fromkeys(proposals(draft)))[:8]
        if len(candidates) == 1 and _REPLY.search(draft) and len(list(_PROPOSE.finditer(draft))) == 1:
            return {}
        if not candidates:
            return {}
        opts = config["options"]
        generation = opts["binding"]()
        receipt = check_precedents(config["host"], candidates, **opts)
        for candidate in candidates:
            item = receipt["results"][candidate.digest]
            if item["retrieval"] == "blocked":
                return {}
            hits = [dict(label=f"w={r['w']}", text=r["text"]) for r in item["evidence"] if item["retrieval"] == "found"]
            if bridge := config.get("advisory"):
                for r in bridge(candidate):
                    if (r.get("advisory") and r.get("retrieval") == "found" and r["candidate_digest"] == candidate.digest):
                        hits.append(
                            dict(
                                label=f"{r['id']}@{r['commit'][:12]}#L{r['line']}",
                                id=r["id"],
                                text=r["excerpt"],
                            )
                        )
            for hit in hits:
                status = "advisory, unknown" if hit.get("id") else item["authority"]
                if reason := _reason(draft, candidate, hit, status):
                    if generation != opts["binding"]() or monotonic() >= deadline:
                        return {}
                    pin = config["host"].internal("locate", query=candidate.proposal, fields="index",
                                                  namespaces=list(opts["namespaces"]), cursor=item["snapshot"][0], limit=1, start=0, kind=1)
                    if (tuple(pin[k] for k in ("cursor", "revocation_epoch", "searchable_s")) != item["snapshot"]
                            or pin.get("unknown_after_erasure") or pin.get("reason") == "blocked_by_policy_or_conflict"):
                        return {}
                    if (monotonic() >= deadline or generation != opts["binding"]()
                            or not config.get("recheck", lambda: True)()):
                        return {}
                    return dict(decision="continue" if host == "agy" else "block", reason=reason)
        return {}

    def worker():
        try:
            if is_incognito_turn(payload.get("lastUserInput") or payload.get("prompt") or ""):
                result.put({})
            else:
                result.put(inspect())
        except Exception:
            result.put({})

    try:
        Thread(target=worker, daemon=True).start()
        decision = result.get(timeout=max(0, deadline - monotonic()))
        return decision if monotonic() < deadline else {}
    except (Empty, RuntimeError):
        return {}
