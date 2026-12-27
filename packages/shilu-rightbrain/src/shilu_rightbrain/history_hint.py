"""Historic observations never establish current policy or environmental state."""
from __future__ import annotations
import re
from datetime import UTC, datetime
from .privacy import sanitize_capture_text
from .hygiene_filters import user_text
from .incognito import is_incognito_turn

NOTICE = "仅为历史观测线索，不构成当前环境或规则有效性的证明。动作前须以当下实测或最新原件为准。"
_ABSOLUTE = re.compile(r"(?:永远|一律|无条件|始终|永久|必然|绝对|从不|任何环境|每次都).{0,24}"
                       r"(?:失[败效]|报错|适用|有效|生效|成功|可行|必须|禁止|执行|不可用|可用|遵守|拒绝)" r"|(?:规则|策略|命令|环境|指令).{0,24}(?:永远|一律|无条件|始终|永久|必然|绝对)"
                       r"|\b(?:always|never|universally|permanently|invariably|in all environments)\b.{0,60}"
                       r"\b(?:fail\w*|appl(?:y|ies|icable)|valid|invalid|succeed\w*|enforc\w*|obey|blocked|allowed)\b"
                       r"|\b(?:always|never|universally|permanently|invariably)\b.{0,48}\b(?:rules?|policy|commands?|tools?|environment)\b"
                       r"|\b(?:rules?|policy|commands?|tools?|environment)\b.{0,36}\b(?:always|never|universally|permanently)\b", re.I)

def navigation_only(text: str) -> bool:
    return bool(text.strip()) and _ABSOLUTE.search(" ".join(text.split())) is None

def observation(text: str, sources: list[dict]) -> dict:
    stamps = [s.get("observed_us") for s in sources]
    usable = [s for s in stamps if type(s) is int and 10**14 <= s < 253402300799000000]
    stamp = datetime.fromtimestamp(max(usable) / 1e6, UTC).isoformat() if usable else "unknown"
    scope = ",".join(sorted({s.get("namespace") or "unknown" for s in sources}))
    scope = re.sub(r"[^\w.\-/:,]", "_", sanitize_capture_text(scope))
    return {"observed_at": stamp, "scope": scope, "text": text, "_observation": True}

def render_observation(row, text: str) -> str:
    return (f"[derived=true instruction_authority=none observed_at={row['observed_at']} "
            f"scope={row['scope']}] {NOTICE} {text}")

_FORBIDDEN_MARKERS = ("companion", "credential", "api_key", "secret_key", "bearer ")
_FOCUS_SKIP = re.compile(
    r"^(?:hi|hello|hey|thanks|thank you|好的|收到|谢谢|嗯|哈哈|在吗|早上好|晚安|继续|继续吧|ok|okay|好的呀|同意|认可|可以|没问题|开干|开始吧|下一步|看下状态|看一下状态|状态|进展|有进展吗|什么情况|如何了|咋样|how is it going|what is the status|status update|keep going|go ahead|proceed|next step)[!！。.!？?，,、\s]*$",
    re.IGNORECASE)
_FOCUS_LEAD_SKIP = re.compile(r"^(?:同意|认可|好的|收到|嗯|行|可以|那就|那这样|那现在|这样|所以|可是|但是|继续|开干|ok|okay)[，,、。！!；;.\s]", re.I)
_FOCUS_COMMAND = re.compile(r"^(?:[/$>#]|git\s|python\s|pytest\s|ruff\s|traceback|error:|fatal:|看下状态|看一下状态|汇报状态|报一下进展)", re.I)
_QUESTION_END = re.compile(r"(?:[?？]|(?:吗|呢|吧|嘛|么|对吧|行吗|可以吗|是不是)[!！。.\s]*)$")
_SENSITIVE_MARKERS = tuple(dict.fromkeys(_FORBIDDEN_MARKERS + ("伴侣", "凭据", "密钥", "token", "私密", "api key", "access key", "private key", "authorization", "cookie", "session key")))
_SENSITIVE_TOKEN_RE = re.compile(r"\{\{[^}]{1,120}\}\}", re.I)
_HOST_BLOCK_RE = re.compile(
    r"<(?P<tag>[a-z0-9_-]*(?:instructions|context)|system|tool_output|command[-_]message|developer)(?:\s[^>]*)?>.*?(?:</(?P=tag)>|$)",
    re.IGNORECASE | re.DOTALL)
_HOST_TAG_RE = re.compile(
    r"</?(?:user_request|system|tool|tool_output|command-message|command_message|assistant|developer)(?:\s[^>]*)?>",
    re.IGNORECASE)
_HOST_PREFIX_RE = re.compile(r"^\s*\[[^\]]{1,80}:\s*[^\]]*\]\s*", re.IGNORECASE)
_HOST_PREFIX_NOTICE_RE = re.compile(
    r"^\s*\[[^\]]{1,80}(?:agent|system|code|tool|notice|instruction|context|message)[^\]]*\]\s*", re.IGNORECASE)
_HOST_LINE_RE = re.compile(
    r"^\s*(?:<[^>]+>|\[/?(?:system|tool|assistant|user_request|command-message)[^\]]*\])\s*$", re.IGNORECASE)
_FOCUS_ABORTED_RE = re.compile(r"<turn_aborted(?:\s[^>]*)?>.*?(?:</turn_aborted>|$)", re.IGNORECASE | re.DOTALL)
_FOCUS_PUNCTUATION_RE = re.compile(r"^[\W_]+$", re.UNICODE)

def _strip_focus_host_envelopes(text: str) -> str:
    """Remove transport wrappers before deciding whether a turn is a focus."""
    clean = str(text or "").replace("\x00", " ").strip()
    if not clean or _FOCUS_ABORTED_RE.search(clean):
        return ""
    clean = user_text(clean)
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
    return "" if not clean or is_incognito_turn(clean) or _FOCUS_PUNCTUATION_RE.fullmatch(clean) else clean

def _focus_title(text: str) -> str:
    clean = _strip_focus_host_envelopes(text)
    if (not clean or len(clean) < 8 or _FOCUS_SKIP.fullmatch(clean) or _FOCUS_LEAD_SKIP.match(clean)
            or _FOCUS_COMMAND.match(clean) or _QUESTION_END.search(clean) or "?" in clean or "？" in clean):
        return ""
    if _SENSITIVE_TOKEN_RE.search(clean) or any(marker in clean.casefold() for marker in _SENSITIVE_MARKERS):
        return ""
    if len(clean) > 180:
        clean = clean[:180].rsplit(" ", 1)[0]
    clean = re.split(r"[。！？!?\n]", clean, maxsplit=1)[0].strip()
    return clean[:120].strip(" ，、:：;；-—")

_FOLLOW_UP = re.compile(r"(?:好|行|批准|赞成|是的|没错|就这样|[你我]?(?:就)?(?:按|照)(?:这个|那个|这样|此)(?:来|做|执行|办|继续)?吧?"
                        r"|(?:你|请你)?(?:继续|执行|开始|处理|做)(?:这个|那个|下去)?吧?" r"|(?:yes|agreed|approved|sounds good|do it|do that|please proceed)"
                        r"|(?:please )?(?:go ahead|proceed|continue)(?: with (?:it|this|that))?)[。.!！;；,，\s]*", re.I)

def is_substantive_handoff(text: str) -> bool:
    """Filter navigation noise without imposing a minimum length on task names."""
    clean = _strip_focus_host_envelopes(text)
    return bool(clean and not (_FOCUS_SKIP.fullmatch(clean) or _FOCUS_LEAD_SKIP.match(clean) or _FOLLOW_UP.fullmatch(clean)))
