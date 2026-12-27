"""Lossy compiler projections only. Never mutate the source turn or read files."""
import posixpath
import re
from hashlib import sha256

_HOST = re.compile(
    r"^\s*(?:\[t3 code:|# agents\.md instructions for |"
    r"<(?:system[_-]message|system-reminder|environment_context|subagent_notification|"
    r"session[_-](?:wake(?:up)?|resume|start)|runtime_info|t3_code_instructions)\b|"
    r"\[(?:session[ _-](?:wake(?:up)?|resume|start)|会话唤醒)\b)", re.I,
)
_WRAPPER = re.compile(
    r"\s*(?:<t3_code_instructions>.*?</t3_code_instructions>\s*)?"
    r"<user_request>(.*?)</user_request>\s*"
    r"(?:<runtime_info>.*?</runtime_info>\s*)?", re.I | re.S,
)
_TOOL_TAG = re.compile(
    r"<(/?)(tool_output|tool_result|function_call_output|tool_call|tool_use|function_call)\b[^>]*>",
    re.I,
)


def _without_outputs(text):
    """Drop nested output blocks. An unclosed block consumes the remainder."""
    stack, kept, cursor = [], [], 0
    for tag in _TOOL_TAG.finditer(text):
        if not stack:
            kept.append(text[cursor:tag.start()])
        if tag[1]:
            if not stack or stack.pop() != tag[2].lower():
                return ""
        elif not tag[0].endswith("/>"):
            stack.append(tag[2].lower())
        cursor = tag.end()
    if not stack:
        kept.append(text[cursor:])
    return "".join(kept)


_ATTACHMENT = re.compile(r"@(?:file|url):", re.I)
_CALLS = {"tool_call", "tool_use", "function_call"}
_OUTPUTS = {"tool", "tool_output", "tool_result", "function_call_output", "function"}


def _short(value, limit):
    if not isinstance(value, str):
        return ""
    return value.strip().split("\n", 1)[0][:limit]


def _call(block):
    call = block.get("function", block)
    if not isinstance(call, dict):
        return None
    name = _short(call.get("name") or call.get("tool_name"), 64)
    if not name:
        return None
    args = call.get("input", call.get("arguments"))
    target = call.get("target") or call.get("goal")
    if not target and isinstance(args, dict):
        target = args.get("target") or args.get("path") or args.get("query")
    return {"name": name, "target": _short(target, 100)}


def _project_text(text, role, result):
    if not isinstance(text, str):
        return
    text = _without_outputs(text)
    if role == "user":
        wrapped = _WRAPPER.fullmatch(text)
        if wrapped and text.casefold().count("<user_request>") == 1 and text.casefold().count("</user_request>") == 1:
            text = wrapped[1]
        if _HOST.match(text) or re.search(r"</?(?:user_request|system_message)\b", text, re.I):
            return
    # With no explicit end delimiter the rest of this block is untrusted.
    marker = _ATTACHMENT.search(text)
    if result.get("attachment_open"):
        result["external_reference"].append(text)
        return
    if marker:
        result["attachment_open"] = True
        result["external_reference"].append(text[marker.start():])
        text = text[:marker.start()]
    if text.strip():
        result["content"].append(text.strip())


def filter_for_rightbrain(turn):
    """Return None for dropped turns. Only content can be attributed to role."""
    role = turn.get("role")
    kind = turn.get("type")
    if not isinstance(role, (str, type(None))) or not isinstance(kind, (str, type(None))):
        return None
    if (role in _OUTPUTS or kind in _OUTPUTS or role in ("system", "developer")
            or turn.get("host_injected") or kind in ("system_message", "session_wake")):
        return None
    result = dict(role=role, content=[], tool_calls=[], external_reference=[])
    if kind in _CALLS or role in _CALLS:
        blocks = [dict(turn, type="tool_call")]
        result["role"] = "assistant"
    elif role in ("user", "assistant"):
        blocks = turn.get("content", turn.get("content_text", ""))
        if not isinstance(blocks, list):
            blocks = [blocks]
    else:
        return None
    for block in blocks:
        if isinstance(block, str):
            _project_text(block, role, result)
        elif isinstance(block, dict):
            kind = block.get("type")
            if not isinstance(kind, str):
                continue
            if kind in _CALLS:
                if call := _call(block):
                    result["tool_calls"].append(call)
            elif kind in ("text", "input_text", "output_text"):
                _project_text(block.get("text"), role, result)
            elif kind in ("file", "url", "attachment", "external_reference"):
                body = block.get("text") or block.get("content")
                if isinstance(body, str):
                    result["external_reference"].append(_without_outputs(body))
    for call in turn.get("tool_calls") or ():
        if isinstance(call, dict) and (projected := _call(call)):
            result["tool_calls"].append(projected)
    result.pop("attachment_open", None)
    result["content"] = "\n".join(result["content"])
    if result["content"] or result["external_reference"] or result["tool_calls"]:
        return result
    return None


def _identity(item):
    path = item.get("normalized_path") or item.get("path")
    scope = item.get("scope")
    domain = item.get("domain_id", item.get("domain", "owner"))
    if not isinstance(path, str) or not path.strip() or not isinstance(scope, str) or not scope.strip():
        return None
    path = posixpath.normpath(path.replace("\\", "/"))
    digest = item.get("file_sha256", item.get("content_sha256"))
    content = item.get("file_content", item.get("content"))
    if digest is None and isinstance(content, (str, bytes)):
        digest = sha256(content.encode() if isinstance(content, str) else content).hexdigest()
    if not isinstance(digest, str) or not re.fullmatch("[0-9a-fA-F]{64}", digest):
        return None
    if isinstance(domain, str) and domain.strip():
        return path, digest.lower(), domain, scope


def dedupe_seen_instructions(items, loaded_files):
    """File-backed items carry a full-file hash or full content and scope.

    Missing provenance cannot prove duplication. Preserve such increments
    and unrelated channels in their original order.
    """
    seen = set()
    for source in loaded_files:
        key = _identity(source)
        if key and posixpath.basename(key[0]) in ("AGENTS.md", "CURRENT.md"):
            seen.add(key)
    kept = []
    for item in items:
        if item.get("kind", item.get("type")) in ("handoff", "profile"):
            key = _identity(item)
            if key:
                if key in seen:
                    continue
                seen.add(key)
        kept.append(item)
    return kept

def user_text(raw):
    """Only the user-authored text, with privacy checked after unwrapping."""
    from .incognito import is_incognito_turn

    projected = filter_for_rightbrain({"role": "user", "content": raw})
    text = projected["content"] if projected else ""
    return "" if is_incognito_turn(text) else text
