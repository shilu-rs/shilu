"""Local fact and output vetoes. Only the host can authorize history."""
from dataclasses import dataclass
from concurrent.futures import ThreadPoolExecutor
import re, unicodedata
from .incognito import is_incognito_turn
from ._coord_select import structured
from .privacy import sanitize_evidence
GATE_TIMEOUT, _GATES = 5, ThreadPoolExecutor(max_workers=2)
_POLICY = ('Classify the current user turn. Return ONLY strict JSON {"route":"ground"} with one route: '
           'override for explicit style, format or persona constraints, fact for exact lookups, ground for '
           'open-ended advice, choices or writing ONLY when authorized to use history this turn. '
           'Any opt-out, negation or request to disregard past context is override, regardless of other requests. '
           'If uncertain return silent. Constraints and facts take priority.')
_POLITE = {"please", "can", "could", "would", "you", "help", "me", "kindly", "to"}
_WRITE = {"draft", "write", "rewrite", "review", "compose", "craft", "redraft", "respond", "reply"}
_MANNER = set("""concise brief short terse formal informal casual professional friendly warm humorous
                 neutral blunt succinct playful sarcastic cheerful direct polite politely simple""".split())
_OUTPUT = set("""answer response reply output writing text tone voice format style persona language email
                 note message memo invitation letter draft announcement summary prose""".split())
_FORMAT = set("""bullet bullets bulletpoints markdown json yaml xml csv table haiku rhyme list paragraph""".split())
_FIELDS = set("""amount total number qty quantity balance price cost rate sum stock inventory date deadline
                 status state tracking id identifier sku serial timestamp eta count address code""".split())
_FETCH = set("""lookup retrieve calculate count report check verify include provide tell find show
                confirm get locate display return give extract print fetch see view read""".split())
# Parse a history reference only as the object of a style instruction.
# Other mentions of 上次, including a second lookup in the same turn, remain intact.
_STYLE_REFERENCE = re.compile(r"(?P<negative>别|不要|不用|无需|请勿|不要再|不)?(?:再)?"
    r"(?P<verb>按照|按|照着|照|沿用|依照|参考|使用|用)?" r"(?:我(?:的)?)?(?:上次|上回|以前|之前|以往|平时|过去)(?:我)?(?:的)?" r"(?:写作|表达|说话)?(?:习惯|风格|写法|口吻|语气|文风|偏好|方式)(?:来)?")

@dataclass(frozen=True)
class _Clause:
    words: tuple[str, ...]
    compact: str
    @classmethod
    def parse(cls, text): return cls(tuple(re.findall("[a-z]+|[0-9]+", text)), "".join(text.split()))
    def matches(self, english="", chinese=""):
        tokens = " " + " ".join(self.words) + " "
        return (any(f" {phrase} " in tokens for phrase in english.split("|") if phrase) or any(phrase in self.compact for phrase in chinese.split() if phrase))
    def personal_style(self):
        return self.matches("my usual|my own|my style|my voice|my tone|my writing|like me|as i would|"
                            "fits me|suits me|suit me|my preferences|my normal|my taste", "我的风格 我平时 我惯用 我一贯 我通常 我的语气 我的口吻 适合我")
    def verb(self):
        head = iter(self.words)
        if self.personal_style() and self.words[:1] in (("based",), ("use",), ("given",), ("using",)):
            for token in head:
                if token in {"preferences", "style", "tone", "voice", "taste"}: break
        return next((word for word in head if word not in _POLITE), None)
    def authors(self):
        return self.verb() in _WRITE or self.matches(
            "how would i respond|how should i write|how would i write", "帮我写 请写 帮我评审 请评审 起草 拟一 写一 写封 写个 写段 写条 改写 润色 " "评审这 写邮件 写信 写回复 发条 发段 群发 发一条 发微信")
    def output_constraint(self):
        has, words = self.matches, self.words
        if has("ignore|forget|disregard|disregarding|ignoring|set aside|override|do not use|don t use|do not follow|don t follow|"
               "without using|without considering|without referencing") and has(
                "my preferences|my usual|history|past preferences|my style|my taste|my habits|what you know|" "everything you know|personalization|prior|previous|persona"):
            return True
        if has("act as|roleplay|role play|in the role of|pretend you|in the style of|just the facts|"
               "just the names|just the answer|only the conclusion|only the answer|answer only|keep your reply|keep your answer"):
            return True
        if has("no|without|skip|avoid|omit|don t|do not") and has("greeting|greetings|sign off|salutation|introduction|explanation|bullets|preamble|emoji|emojis"):
            return True
        if self.verb() in {"answer", "respond", "reply", "speak", "write"} and has("briefly|concisely|succinctly|formally|casually|in a|in an|in the voice of"):
            return True
        if has("tone|voice|persona|format|style") and not self.personal_style() and has(
                "use|using|answer|reply|respond|speak|adopt|switch to|change|in a|in an|with a|with an"):
            return True
        # Count + output unit, not a number describing the requested activity.
        for i, word in enumerate(words):
            prior = words[max(0, i-3):i]
            if word.rstrip("s") in {"line", "sentence", "word", "paragraph", "character"} and prior and (
                    prior[-1].isdigit() or prior[-1] in {"one", "two", "three", "four", "five", "single"}):
                return True
            if word in _FORMAT and (len(words) <= 2 or "only" in words[i+1:i+3]
                                    or self.verb() in {"use", "output", "answer", "respond", "reply"} or set(prior) & {"output", "only", "numbered", "no"}
                                    or word in {"bullets", "json", "markdown", "csv", "yaml", "xml"} and set(prior) & {"in", "as", "using", "with"}):
                return True
            if word in _MANNER and (len(words) == 1 or self.verb() in {"be", "keep", "stay", "sound"} or set(words[i+1:i+3]) & _OUTPUT):
                return True
        # Standalone follow-up directives such as "Make it warmer" or "Poetic, please".
        if self.verb() in {"keep", "make"} and has("keep it|make it") and len(words) <= 6: return True
        if len(words) == 2 and words[-1] == "please": return True
        return self.chinese_constraint()
    def chinese_constraint(self):
        has = self.matches
        if has("", "显式要求 忽略偏好 忽略我 无视我 别管我 别参考 别带个人 不参考 不沿用 不照搬 " "不考虑我 不按我 抛开我 撇开我 不用我 别用我 不要用我 去掉所有客套 只给 只写 只发 " "只输出 仅输出 扮演 假装你 模仿 口吻 语气 文风 人设"):
            if not self.personal_style() or has("", "不要 不用 别 忽略 禁止"): return True
        if has("", "请用 改用 采用 只用 输出 回答 回复 表达 写成") and has("", "简短 简洁 极简 直白 表格 列表 分点 分行 清单 编号 分条 中文 英文 口语 书面 格式"):
            return True
        if has("", "恰好 至多 不超过 以内 控制在 限定 只要 仅限") and has("", "行 句 字 条 段"): return True
        return any(c.startswith(("用", "请用", "以", "请以")) and "写" in c and not self.personal_style() for c in self.compact.split(","))
    def author_modifier(self):
        # An unspecified manner, role or language attached to a writing verb.
        for i, word in enumerate(self.words):
            if word in {"in", "as", "like", "using", "with", "sound", "sounds"}:
                tail = _Clause(self.words[i+1:], "")
                if tail.personal_style() or tail.matches("usual|me|i would"): continue
                # A prepositional phrase within the topic describes the subject.
                if word in {"in", "with", "using"} and set(self.words[:i]) & {"about", "regarding", "describing", "discussing", "concerning"}:
                    continue
                if word == "with" and not (set(tail.words) & (_FORMAT | _OUTPUT | _MANNER)): continue
                return True
        if self.matches("from the perspective|make it|instead|this time|no greeting", "写得 写成 写作时 像 角度 视角 务必 押韵 换成 改成 不要 不加 去掉"):
            return True
        return any(c.startswith(("用", "以", "按", "照", "改", "换")) and not self.personal_style() for c in self.compact.split(","))
    def field_request(self):
        # Require an interrogative or retrieval predicate governing the field.
        # "reduce the cost" and "small number of" do not request a value.
        for i, field in enumerate(self.words):
            if field not in _FIELDS: continue
            prior = self.words[max(0, i-7):i]
            if prior and prior[-1] in {"low", "high", "small", "large"}: continue
            # An explicit fetch takes precedence over a separate advice request.
            if set(prior) & _FETCH:
                last = next(w for w in reversed(prior) if w in _FETCH)
                if last != "get" or "into" not in prior: return True
            if self.authors() and "with" in prior and "the" in prior: return True
            if not prior or "exact" in prior: return True
            # A copular question asks for a value. A purpose clause following
            # "ways to ..." asks for an intervention on that value.
            if "to" in prior or "some" in prior: continue
            if set(prior) & {"which", "what", "whose"} and (set(prior) & {"is", "are", "was", "were", "s", "the", "my"} or prior[-1] in {"what", "which"}):
                return True
        return False
    def lookup(self):
        has = self.matches
        # Interrogative inversion distinguishes "when did ..." from "when I ...".
        if any(a in {"when", "where", "who"} and b in {"is", "s", "are", "was", "were", "did", "does", "has"} for a, b in zip(self.words, self.words[1:])):
            return True
        if has("check whether|check if|verify whether|confirm whether|what day|what date|" "how much|how many|how often|how long|whose|what time|which day|how old|how far|"
               "how expensive|how soon|how late|how early|what did|what was|what were|did i|did you|"
               "have i|did we|did they|look up|lookup|retrieve|list all|calculate|count|quote|verbatim|"
               "read back|recite|word for word|which was|which were|what happened|reference number|" "tracking number|exact wording|exact words",
               "多少 何时 哪天 哪年 哪月 哪日 什么时候 何处 是谁 谁的 叫什么 了吗 是否 上次 曾经 当时 " "查找 查一下 查询 查订单 核对 统计 计算 原话 原文 原句 原样 逐字 复述 检索 核实 在哪 " "还有货 型号 推荐码 哪一笔 哪一单 哪一条"):
            return True
        if has("what|which") and has("last week|last month|last year|yesterday|previously") and not has("should|could|would|can"):
            return True
        if self.field_request(): return True
        # 几 may be an indefinite determiner in advice or background.
        if any(c == "几" and self.compact[max(0, i-1):i] not in {"荐", "议", "这", "那", "近", "前", "些", "给", "选", "挑"} for i, c in enumerate(self.compact)):
            return True
        if any(verb + "的" in self.compact for verb in ("推荐", "评审", "起草", "写", "发", "选择")): return True
        if self.compact.endswith(("没", "了么", "正常吗", "有货吗")): return True
        return has("", "价格 单价 价钱 总额 金额 余额 数量 总数 次数 库存 编号 单号 号码 编码 状态 日期 截止日 " "精确 准确 数值 比例 占比 进度") and has("", "查 哪 是 给出 告诉 列出")
    def route(self):
        refs = [m for m in _STYLE_REFERENCE.finditer(self.compact) if m["verb"] or m["negative"]]
        if any(m["negative"] for m in refs): return "override"
        rest = self.compact
        for match in reversed(refs): rest = rest[:match.start()] + rest[match.end():]
        request = _Clause(self.words, rest)
        if request.output_constraint(): return "override"
        if request.lookup(): return "fact"
        if request.authors() and request.author_modifier(): return "override"

def route_persona(question, *, intent_gate=None):
    """Only a trusted, per-turn host decision may authorize history. Local vetoes win."""
    if type(question) is not str or not question.strip() or len(question.encode()) > 4096: return "silent"
    text = unicodedata.normalize("NFKC", question).casefold()
    if is_incognito_turn(text): return "silent"
    acts = {_Clause.parse(part).route() for part in re.split(r"[。.!?;\n]", text) if part.strip()}
    for veto in ("override", "fact"):
        if veto in acts: return veto
    if not callable(intent_gate) or sanitize_evidence(question) != question: return "silent"
    messages = [dict(role="system", content=_POLICY), dict(role="user", content=question)]
    future = _GATES.submit(intent_gate, "intent", messages, {}, ())
    try:
        route = structured(future.result(timeout=GATE_TIMEOUT), "route")
        return route if type(route) is str and route in ("ground", "override", "fact", "silent") else "silent"
    except Exception:
        future.cancel()
        return "silent"
