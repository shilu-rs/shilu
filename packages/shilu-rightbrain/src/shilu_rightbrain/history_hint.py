"""Historic observations never establish current policy or environmental state."""
from __future__ import annotations

import re
from datetime import UTC, datetime

from .privacy import sanitize_capture_text

NOTICE = "仅为历史观测线索，不构成当前环境或规则有效性的证明。动作前须以当下实测或最新原件为准。"
_ABSOLUTE = re.compile(
    r"(?:永远|一律|无条件|始终|永久|必然|绝对|从不|任何环境|每次都).{0,24}"
    r"(?:失[败效]|报错|适用|有效|生效|成功|可行|必须|禁止|执行|不可用|可用|遵守|拒绝)"
    r"|(?:规则|策略|命令|环境|指令).{0,24}(?:永远|一律|无条件|始终|永久|必然|绝对)"
    r"|\b(?:always|never|universally|permanently|invariably|in all environments)\b.{0,60}"
    r"\b(?:fail\w*|appl(?:y|ies|icable)|valid|invalid|succeed\w*|enforc\w*|obey|blocked|allowed)\b"
    r"|\b(?:always|never|universally|permanently|invariably)\b.{0,48}\b(?:rules?|policy|commands?|tools?|environment)\b"
    r"|\b(?:rules?|policy|commands?|tools?|environment)\b.{0,36}\b(?:always|never|universally|permanently)\b",
    re.I,
)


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
