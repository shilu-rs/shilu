"""Pure behavioral directive and short reply classification."""

import re

_STYLE = ("呈现", "排版", "详略", "术语", "表达", "风格", "格式", "简洁", "详细", "中文", "英文")
_ACTION = (
    "执行", "测试", "发版", "发布", "git", "push", "deploy", "rm", "删除", "外发",
    "凭据", "权限", "预算", "审批", "禁止", "严禁", "必须", "先问", "停服务",
    "覆盖", "改代码", "不要改", "修改代码", "提交", "推送", "部署", "脚本", "数据库",
)

_REPLY_YES = frozenset({"记", "记住", "记下", "记录", "记一下", "记下来", "好的", "好", "好呀", "行", "可以", "ok", "yes", "没问题", "确认", "批准", "同意"})
_REPLY_NO = frozenset({"不用", "不用了", "不记", "别记", "不要记", "算了", "取消", "拒绝", "不要", "no", "dismiss", "ignore", "跳过"})
_REPLY_PUNCT = "\t\r\n 。！？,.!~～、，；;:：?？"
_REPLY_PARTICLES = "呀啊哦呢哈啦呗"

_CHINESE_RULE_PREFIX = re.compile(
    r"(?:以后(?:都|一律|不要|别|统一|请|按|默认|优先)|从今以后|永久|永远(?:不要|别)|不要再|别再|统一按|一律|严禁|请保持|请统一|输出偏好|回复偏好|回复格式|输出格式|偏好.*(?:排版|格式|简洁|详细|风格|术语)|默认(?:走|选|优先|用|按|锁定)|优先(?:订阅|选择|使用|走)|(?:请)?记住(?:[：:，, ]|$))",
    re.IGNORECASE,
)
_ENGLISH_DIRECTIVE_PREFIX = re.compile(
    r"(?:"
    r"\bfrom now on\b"
    r"|\bgoing forward\b"
    r"|\bi prefer\b"
    r"|\bplease avoid\b"
    r"|\bplease\s+(?:always|never|do not|don't|remember (?:to|that))\b"
    r"|\byou\s+(?:must|should)\s+(?:not|always|never)\b"
    r"|(?:^|[.;:!?]\s*|(?:from now on|going forward|in future)\s*,?\s*)(?:always|never|do not|don't|remember (?:to|that))\b"
    r")",
    re.IGNORECASE,
)
_ENGLISH_POLITE_RULE = re.compile(
    r"(?:^\s*(?:from now on|going forward|please)\b.*\b(?:from now on|going forward|always|never|concise|format|formatting|replies|responses|avoid|prefer)\b"
    r"|\b(?:from now on|going forward)\b)",
    re.IGNORECASE,
)
_INFO_QUESTION_PREFIX = re.compile(
    r"^(?:why\b|what\b|how\b|should i\b|do you\b|did you\b|is it\b|are there\b|where\b|when\b|who\b|which\b)",
    re.IGNORECASE,
)
_REQUEST_QUESTION_PREFIX = re.compile(r"^(?:can you\b|could you\b|would you\b)", re.IGNORECASE)
_FORGET_REQUEST = re.compile(r"(?:ask[_ -]?to[_ -]?forget|please forget\b|forget that\b|forget my\b)", re.IGNORECASE)


def _is_explicit_rule_signal(text: str) -> bool:
    """Accept only explicit behavioral directives or preference syntax."""
    clean = re.sub(r"\s+", " ", str(text or "")).strip()
    if not clean or _INFO_QUESTION_PREFIX.match(clean):
        return False
    has_chinese_rule = bool(_CHINESE_RULE_PREFIX.search(clean)) or (
        len(clean) >= 4 and any(word in clean for word in ("执行", "部署", "发布", "测试", "检查"))
    )
    has_english_rule = bool(_ENGLISH_DIRECTIVE_PREFIX.search(clean))
    if _FORGET_REQUEST.search(clean):
        # Pure forget/erasure requests (even with trailing "from now on") are
        # never S3 rules; only allow an explicit replacement directive clause
        # (never triggers any deletion).
        replacement_clause = re.search(
            r"(?:(?:\band\b|\binstead\b|，|,|;)\s*(?:please\s+)?(?:use|always|never|keep|reply|respond|format|switch\s+to|prefer|avoid)\b.*?\b(?:from now on|going forward)\b"
            r"|(?:改用|改为|以后(?:都|一律|统一|改用|请用)))",
            clean,
            re.IGNORECASE,
        )
        if not replacement_clause:
            return False
    if clean.endswith(("?", "？")):
        if _REQUEST_QUESTION_PREFIX.match(clean):
            return False
        if not (has_chinese_rule or (_ENGLISH_POLITE_RULE.search(clean) and has_english_rule)):
            return False
    elif _REQUEST_QUESTION_PREFIX.match(clean):
        return False
    return has_chinese_rule or has_english_rule


def normalize_short_reply(text: str) -> str:
    value = "".join(str(text or "").strip().split()).casefold()
    value = value.strip(_REPLY_PUNCT)
    while value and value[-1] in _REPLY_PARTICLES:
        value = value[:-1].strip(_REPLY_PUNCT)
    return value


def classify_short_reply(text: str) -> str | None:
    clean = normalize_short_reply(text)
    if clean in _REPLY_YES:
        return "accept"
    if clean in _REPLY_NO:
        return "reject"
    return None


def classify_tier(text: str) -> int:
    clean = str(text).casefold()
    return 1 if any(word in clean for word in _STYLE) and not any(word in clean for word in _ACTION) else 2
