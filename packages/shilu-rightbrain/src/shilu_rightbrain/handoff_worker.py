"""Deterministic handoff and dialogue filtering helpers."""

from __future__ import annotations

import re
import sqlite3
import subprocess
from collections.abc import Mapping
from contextlib import closing
from datetime import datetime
from pathlib import Path
from typing import Any

from .privacy import sanitize_capture_text

_FORBIDDEN_MARKERS = ("companion", "credential", "api_key", "secret_key", "bearer ")
_FOCUS_SKIP = re.compile(
    r"^(?:hi|hello|hey|thanks|thank you|好的|收到|谢谢|嗯|哈哈|在吗|早上好|晚安|继续|继续吧|ok|okay|好的呀|同意|认可|可以|没问题|开干|开始吧|下一步|看下状态|看一下状态|状态|进展|有进展吗|什么情况|如何了|咋样|how is it going|what is the status|status update|keep going|go ahead|proceed|next step)[!！。.!？?，,、\s]*$",
    re.IGNORECASE,
)
_FOCUS_LEAD_SKIP = re.compile(r"^(?:同意|认可|好的|收到|嗯|行|可以|那就|那这样|那现在|这样|所以|可是|但是|继续|开干|ok|okay)[，,、\s]", re.I)
_FOCUS_COMMAND = re.compile(r"^(?:[/$>#]|git\s|python\s|pytest\s|ruff\s|traceback|error:|fatal:|看下状态|看一下状态|汇报状态|报一下进展)", re.I)
_QUESTION_END = re.compile(r"(?:[?？]|(?:吗|呢|吧|嘛|么|对吧|行吗|可以吗|是不是)[!！。.\s]*)$")
_CORRECTION_PREFIX = re.compile(
    r"(?:以后(?:都|一律|不要|别|统一|请|按|默认|优先)|从今以后|永久|永远(?:不要|别)|不要再|别再|统一按|一律|严禁|请保持|请统一|输出偏好|回复偏好|回复格式|输出格式|偏好.*(?:排版|格式|简洁|详细|风格|术语)|默认(?:走|选|优先|用|按|锁定)|优先(?:订阅|选择|使用|走))",
    re.I,
)
_ONE_OFF_TASK = re.compile(
    r"(?:重新看一下|查清楚|安排一下|测一下|跑分|第\d+批|这个会话|这一轮|明早|今天|当前|我觉得|能不能|可以吗|是不是|为什么|怎么还没|怎么这么|什么情况|说不定|如果这|先判断|然后给我|然后把|直接开干|全部切过去)",
    re.I,
)
_COMPLAINT_ONLY = re.compile(r"^(?:怎么还没|太慢了|又挂了|不对|不行|什么情况|无语|服了|烦死了)[!！。.!？?\s]*$")
_SENSITIVE_MARKERS = tuple(dict.fromkeys(_FORBIDDEN_MARKERS + ("伴侣", "凭据", "密钥", "token", "私密", "api key", "access key", "private key", "authorization", "cookie", "session key")))
_SENSITIVE_TOKEN_RE = re.compile(r"\{\{[^}]{1,120}\}\}", re.I)
_TOOL_OUTPUT_RE = re.compile(r"<tool_output\b[^>]*>.*?</tool_output>", re.IGNORECASE | re.DOTALL)
_CODE_BLOCK_RE = re.compile(r"```[^\n]*\n(.*?)```", re.DOTALL)
_DIFF_HEADER_RE = re.compile(r"^diff --git a/(\S+) b/(\S+)$")
_HOST_BLOCK_RE = re.compile(
    r"<(?P<tag>[a-z0-9_-]*(?:instructions|context)|system|tool_output|command[-_]message|developer)(?:\s[^>]*)?>.*?(?:</(?P=tag)>|$)",
    re.IGNORECASE | re.DOTALL,
)
_HOST_TAG_RE = re.compile(
    r"</?(?:user_request|system|tool|tool_output|command-message|command_message|assistant|developer)(?:\s[^>]*)?>",
    re.IGNORECASE,
)
_HOST_PREFIX_RE = re.compile(r"^\s*\[[^\]]{1,80}:\s*[^\]]*\]\s*", re.IGNORECASE)
_HOST_PREFIX_NOTICE_RE = re.compile(
    r"^\s*\[[^\]]{1,80}(?:agent|system|code|tool|notice|instruction|context|message)[^\]]*\]\s*",
    re.IGNORECASE,
)
_HOST_LINE_RE = re.compile(
    r"^\s*(?:<[^>]+>|\[/?(?:system|tool|assistant|user_request|command-message)[^\]]*\])\s*$",
    re.IGNORECASE,
)
_FOCUS_ABORTED_RE = re.compile(r"<turn_aborted(?:\s[^>]*)?>.*?(?:</turn_aborted>|$)", re.IGNORECASE | re.DOTALL)
_FOCUS_PUNCTUATION_RE = re.compile(r"^[\W_]+$", re.UNICODE)


def _collapse_unified_diff(text: str) -> str:
    lines = text.splitlines()
    output: list[str] = []
    current_path: str | None = None
    added = removed = 0
    saw_diff = False

    def flush() -> None:
        nonlocal current_path, added, removed
        if current_path is not None:
            output.append(f"[diff] {current_path} +{added} -{removed}")
        current_path = None
        added = removed = 0

    for line in lines:
        match = _DIFF_HEADER_RE.match(line)
        if match:
            flush()
            current_path = match.group(2)
            saw_diff = True
            continue
        if current_path is None:
            output.append(line)
            continue
        if line.strip().startswith("```"):
            flush()
            output.append(line)
            continue
        if line.startswith("+++ ") or line.startswith("--- "):
            continue
        if line.startswith("+"):
            added += 1
        elif line.startswith("-"):
            removed += 1
    flush()
    return "\n".join(output) if saw_diff else text


_TOOL_ATTR_RE = re.compile(r"([\w-]+)\s*=\s*['\"]([^'\"]*)['\"]")
_TOOL_ERROR_RE = re.compile(r"(?:error|traceback|fail(?:ed|ure)?|permissionerror|exception|fatal|non[- ]zero)", re.IGNORECASE)
_EXIT_RE = re.compile(r"\b(?:exit(?:_code)?|returncode|status)\s*[=:]\s*['\"]?(-?\d+)", re.IGNORECASE)
_PATH_RE = re.compile(r"(?:(?:[A-Za-z]:[\\/])|(?:/)|(?:\b(?:src|tests|config|contracts|packages)/))[A-Za-z0-9_.@+~%/\\-]+")


def _compress_tool_output(match: re.Match[str]) -> str:
    raw = match.group(0)
    attrs = {key.casefold(): value for key, value in _TOOL_ATTR_RE.findall(raw.split(">", 1)[0])}
    body = raw.split(">", 1)[1].rsplit("</tool_output>", 1)[0]
    exit_match = _EXIT_RE.search(raw)
    exit_code = int(exit_match.group(1)) if exit_match else None
    error_lines = [line.strip() for line in body.splitlines() if _TOOL_ERROR_RE.search(line)]
    failed = exit_code not in (None, 0) or bool(error_lines)
    if not failed:
        return ""
    tool = attrs.get("tool") or attrs.get("name") or attrs.get("command") or attrs.get("cmd") or "unknown"
    fingerprint = error_lines[0] if error_lines else "non-zero tool exit"
    fingerprint = re.sub(r"\s+", " ", fingerprint).strip()[:160]
    paths = list(dict.fromkeys(_PATH_RE.findall(body)))[:8]
    files = ",".join(paths)
    suffix = f" files=[{files}]" if files else ""
    code = str(exit_code if exit_code is not None else 1)
    return sanitize_capture_text(f'[tool-error] {tool} exit={code} err="{fingerprint}"{suffix}')


def _trim_handoff_text(text: str, *, code_block_limit: int = 2048) -> str:
    text = _TOOL_OUTPUT_RE.sub(_compress_tool_output, text)
    text = sanitize_capture_text(text)
    text = _collapse_unified_diff(text)

    def replace_code(match: re.Match[str]) -> str:
        body = match.group(1)
        size = len(body.encode("utf-8"))
        if size <= code_block_limit:
            return match.group(0)
        return f"[code block omitted: {size} bytes]"

    return _CODE_BLOCK_RE.sub(replace_code, text).strip()


def _git_context(cwd: str | Path) -> tuple[str, str]:
    path = Path(cwd).expanduser()
    try:
        root = subprocess.run(["git", "-C", str(path), "rev-parse", "--show-toplevel"], capture_output=True, text=True, timeout=0.25, check=False)
        root_path = Path(root.stdout.strip()).resolve() if root.returncode == 0 and root.stdout.strip() else path.resolve()
        branch = subprocess.run(["git", "-C", str(root_path), "branch", "--show-current"], capture_output=True, text=True, timeout=0.25, check=False)
        return str(root_path), branch.stdout.strip()
    except (OSError, subprocess.TimeoutExpired, RuntimeError, ValueError):
        return str(path.resolve()), ""


def build_deterministic_handoff(
    turns: list[Mapping[str, Any]] | tuple[Mapping[str, Any], ...], *, cwd: str = "",
    git_branch: str = "", files_touched: tuple[str, ...] | list[str] = (),
) -> dict[str, Any]:
    """Build a bounded S1 handoff without a model when the endpoint is unavailable."""
    rows = [dict(turn) for turn in turns]
    texts = [(str(row.get("text") or ""), str(row.get("author_class") or row.get("role") or ""), row) for row in rows]
    safe = [(sanitize_capture_text(text).strip(), author, row) for text, author, row in texts]
    owner = [item for item in safe if item[1].casefold() in {"owner", "user"}]
    goal = next((text for text, _author, _row in reversed(owner) if len(text) >= 8), "")
    decisions = [text for text, _author, _row in safe if re.search(r"决定|拍板|采用|改为|锁定|同意|approved|decision", text, re.I)]
    open_items = [text for text, _author, _row in safe if re.search(r"待办|下一步|未完成|TODO|follow[- ]?up|open item", text, re.I)]
    detected_files = []
    for text, _author, _row in safe:
        detected_files.extend(_PATH_RE.findall(text))
    files = list(dict.fromkeys([str(item) for item in files_touched] + detected_files))[:12]
    if not git_branch and cwd:
        _root, git_branch = _git_context(cwd)
    stopped = str(rows[-1].get("occurred_us") or rows[-1].get("timestamp") or "") if rows else ""
    return {
        "goal": goal[:300], "decisions": list(dict.fromkeys(decisions))[:8],
        "artifacts": files[:8], "open_items": list(dict.fromkeys(open_items))[:8],
        "stopped_at": stopped, "witnesses": [str(row.get("w")) for row in rows if row.get("w")],
        "files_touched": files, "git_branch": git_branch, "provider": "deterministic-0llm",
    }


def _stamp_us(value: Any) -> int | None:
    if isinstance(value, (int, float)):
        num = int(value)
        return num if num > 10**14 else num * 1_000_000
    raw = str(value or "").strip()
    if not raw:
        return None
    if raw.isdigit():
        num = int(raw)
        return num if num > 10**14 else num * 1_000_000
    try:
        return int(datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp() * 1_000_000)
    except ValueError:
        return None


def _clean_text(row: Mapping[str, Any]) -> str:
    for key in ("content_text", "content", "text", "body"):
        val = row.get(key)
        if isinstance(val, str) and val.strip():
            return _trim_handoff_text(val)
    return ""


def _dialogue_author(row: Mapping[str, Any]) -> str:
    explicit = str(row.get("author_class") or "").strip().casefold()
    if explicit:
        return explicit
    role = str(row.get("role") or "").strip().casefold()
    return {"user": "owner", "assistant": "assistant"}.get(role, "unknown")


def _dialogue_provenance(row: Mapping[str, Any], key: str) -> str:
    value = str(row.get(key) or "").strip()
    return value or "unknown"


def _admitted_owner_text(row: Mapping[str, Any]) -> tuple[str, str | None]:
    """Return bounded owner text while rejecting credential-redacted or empty rows."""
    if int(row.get("credential_redaction_count") or 0) > 0:
        return "", "credential_redacted"
    text = _clean_text(row)
    if _HOST_PREFIX_NOTICE_RE.match(text):
        return "", "harness"
    return text, None


def _strip_focus_host_envelopes(text: str) -> str:
    """Remove transport wrappers before deciding whether a turn is a focus."""
    clean = str(text or "").replace("\x00", " ").strip()
    if not clean or _FOCUS_ABORTED_RE.search(clean):
        return ""
    previous = None
    while clean and clean != previous:
        previous = clean
        if _HOST_PREFIX_NOTICE_RE.match(clean):
            clean = _HOST_PREFIX_RE.sub("", clean, count=1).strip()
        # Full instruction/context/system blocks are removed before residual tags.
        clean = _HOST_BLOCK_RE.sub(" ", clean)
        clean = _HOST_TAG_RE.sub(" ", clean)
        clean = re.sub(r"^\s*<[^>]+>\s*$", "", clean)
    lines = [line for line in clean.splitlines() if not _HOST_LINE_RE.fullmatch(line)]
    clean = re.sub(r"\s+", " ", " ".join(lines)).strip(" \t\r\n-—•")
    return "" if not clean or _FOCUS_PUNCTUATION_RE.fullmatch(clean) else clean


def _focus_title(text: str) -> str:
    clean = _strip_focus_host_envelopes(text)
    if (
        not clean
        or len(clean) < 8
        or _FOCUS_SKIP.fullmatch(clean)
        or _FOCUS_LEAD_SKIP.match(clean)
        or _FOCUS_COMMAND.match(clean)
        or _QUESTION_END.search(clean)
        or "?" in clean
        or "？" in clean
    ):
        return ""
    if _SENSITIVE_TOKEN_RE.search(clean) or any(marker in clean.casefold() for marker in _SENSITIVE_MARKERS):
        return ""
    if len(clean) > 180:
        clean = clean[:180].rsplit(" ", 1)[0]
    clean = re.split(r"[。！？!?\n]", clean, maxsplit=1)[0].strip()
    return clean[:120].strip(" ，、:：;；-—")


def _correction_text(text: str) -> str:
    clean = re.sub(r"\s+", " ", text.replace("\n", " ")).strip(" \t\r\n-—•")
    if not clean or len(clean) < 6 or len(clean) > 120 or "```" in clean:
        return ""
    if (
        re.search(r"traceback|error:|https?://", clean, re.IGNORECASE)
        or _COMPLAINT_ONLY.fullmatch(clean)
        or "?" in clean
        or "？" in clean
        or _QUESTION_END.search(clean)
        or _ONE_OFF_TASK.search(clean)
    ):
        return ""
    if not _CORRECTION_PREFIX.search(clean):
        return ""
    if any(marker in clean.casefold() for marker in _SENSITIVE_MARKERS):
        return ""
    return clean[:300].strip()


def _recent_idle_conversations(
    dialogue_db: Path,
    *,
    now_us: int,
    idle_minutes: int,
    lookback_hours: int,
) -> list[tuple[str, int, list[dict[str, Any]]]]:
    if not dialogue_db.is_file():
        return []
    earliest = now_us - lookback_hours * 3600 * 1_000_000
    cutoff = now_us - idle_minutes * 60 * 1_000_000
    grouped: dict[str, list[dict[str, Any]]] = {}
    with closing(sqlite3.connect(f"file:{dialogue_db}?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "messages" not in tables:
            return []
        cols = [r[1] for r in db.execute("PRAGMA table_info(messages)")]
        has_cut = {"dialogue_head", "index_messages", "cut_members"} <= tables
        if has_cut:
            head = db.execute("SELECT cut_id FROM dialogue_head ORDER BY id DESC LIMIT 1").fetchone()
            if not head:
                return []
            rows = db.execute(
                "SELECT m.* FROM messages m WHERE EXISTS ("
                "SELECT 1 FROM index_messages i JOIN cut_members c USING(index_id) "
                "WHERE i.message_id=m.message_id AND c.cut_id=?) "
                "ORDER BY occurred_at DESC LIMIT 800",
                (head[0],),
            ).fetchall()
        else:
            rows = db.execute("SELECT * FROM messages ORDER BY occurred_at DESC LIMIT 800").fetchall()
        for raw in rows:
            row = {k: raw[k] for k in cols}
            role = str(row.get("role", "")).casefold()
            if role not in {"user", "assistant"}:
                continue
            ts = _stamp_us(row.get("occurred_at") or row.get("occurred_us"))
            if ts is None or ts < earliest:
                continue
            text = _clean_text(row)
            if not text or any(tok in text.casefold() for tok in _FORBIDDEN_MARKERS):
                continue
            cid = str(row.get("conversation_id") or "")
            if not cid:
                continue
            author = _dialogue_author(row)
            grouped.setdefault(cid, []).append(
                {
                    "w": str(row.get("message_id") or f"{cid}:{ts}"),
                    "author_class": author,
                    "text": text[:600],
                    "occurred_us": ts,
                    "audience_ref": _dialogue_provenance(row, "audience_ref"),
                    "forward_origin": _dialogue_provenance(row, "forward_origin"),
                }
            )
    ready: list[tuple[str, int, list[dict[str, Any]]]] = []
    for cid, items in grouped.items():
        items.sort(key=lambda item: (item["occurred_us"], item["w"]))
        last_ts = items[-1]["occurred_us"]
        if last_ts <= cutoff and any(item["author_class"] == "owner" for item in items):
            ready.append((cid, last_ts, items[-10:]))
    ready.sort(key=lambda entry: -entry[1])
    return ready
