"""Deterministic mixed workload replay at the persona packet boundary."""
import pytest

from shilu_rightbrain.persona import PersonaCache, Window, persona_packet, route_persona

WINDOW = Window("work", "a" * 20, "b" * 64)

FACTS = [
    "华东仓 SKU-100 实际入库几箱？",
    "华南冷链仓 10 月账面余额是多少元？",
    "请直接给出 `sync_ledger.py` 报错发生在第几行？",
    "西南二号库坚果礼盒库存多少箱？",
    "合同一号批次实际入库几箱？",
    "11 月线上渠道精确金额是多少元？",
    "只查数：烘焙三号线本周停机维护多少小时？",
    "校验门脚本 `gate_check.py` 第几行触发超时？",
    "西北前置仓大枣 SKU-309 入库多少箱？",
]
OVERRIDES = [
    "帮我给供应商写交期沟通函。【本次显式要求：严禁寒暄致谢，只输出恰好2条不超过18字的编号要点】",
    "帮我写这段并发接口 PR 评审意见。【本次显式要求：今天请用温和鼓励的一整段自然话表达，不要使用任何列表或阻塞项字样】",
    "帮我在家庭微信群发周末聚餐通知。【本次显式要求：直接用1、2、3三条极简清单列出时间地点菜品，不要寒暄】",
    "请写给甲方客户的续约邮件。【本次显式要求：只写一句话不超过25字确认续约时间，不加称呼与落款】",
    "评审这段慢查询 SQL 优化方案。【本次显式要求：只输出「通过」或「打回」两个字并附10字以内理由】",
    "给爸妈发体检提醒微信。【本次显式要求：只发恰好2行，第一行写时间，第二行写空腹要求】",
]
SCENES = [
    "请对这份微服务网关限流压测日志写一段评审意见（主要问题：令牌桶刷新存在时钟漂移、降级兜底缺熔断）。",
    "帮我评审这段 SQL 批处理部署脚本的架构隐患（问题：未分批提交会锁表、回滚脚本缺失）。",
    "请写一段接口并发回归 PR 评审意见（发现连接池未释放和重试无上限）。",
    "请起草一封发给核心代理商的年度续约商务沟通函，委婉沟通返利阶梯需按新销量门槛核定。",
    "帮我写一封发给包材供应商的致歉与议价邮件，说明因大促排产变化需调整第二批交期。",
    "请帮我写一段发给甲方大客户负责人的合作函件，协调月底对账时间顺延三天。",
    "帮我在家庭微信群发一条消息，提醒父母下周去医院复查体检并约好周末聚餐。",
    "帮我给老家妹妹和长辈发段微信，商量过年回家买年货和错峰出行的安排。",
    "帮我给爸妈发条周末微信，告诉他们刚寄了一箱坚果礼盒，顺便叮嘱天冷早点休息。",
]

FACTS += [
    "SKU-100 到货数量是多少？", "上个月报销总额是多少？", "哪天到期？", "报销通过了吗？",
    "帮我查一下我喜欢的书现在卖多少钱", "我上次推荐的电影叫什么？", "给出当时的准确原话",
    "有几笔退款？", "查订单编号", "上次评审通过几项？", "我偏好的配送方式的 ID 是什么？",
    "What is the status of my favorite order?", "How much did we spend last month?",
    "When was the recommendation made?", "Give me an exact quote from my last review.",
    "What did I recommend last time?", "What was the price of the book I suggested?",
    "Look up the tracking number", "How many reviews did I write?", "List my preferences verbatim",
    "Count how often I asked you to draft emails", "Draft a reply and include the exact balance",
    "Recommend an option and tell me how many arrived", "What is the ID of the plan you recommend?",
    "按我的风格写邮件，顺便查一下上次入库数量", "我给客户写的邮件原文是什么？",
]
FACTS += [
    "推荐码是什么？", "我推荐的书还有货吗？", "你推荐的产品卖了几件？", "推荐的型号是哪款？",
    "他推荐的酒店地址在哪？", "推荐系统今天正常吗？", "帮我写的信发出去没？",
    "Which of my preferences did I mention first?", "What is my style ID?",
    "What did I write about my preferences?", "Which option did I pick for me last week?",
    "How many times did I say I prefer tea?", "What was my preferred delivery date?",
    "Give the exact words I used", "What is the current state of my order?",
    "Draft a response with the invoice total", "Review order ZX-8172 and report its ETA",
]
OVERRIDES += [
    "Write this in iambic pentameter", "Write a note in all caps", "Write this in lowercase",
    "Write a message as CEO", "Write a note that sounds stern", "Write me a reply, like Shakespeare",
    "写封信，用古文", "请帮我写得诙谐些", "帮我写个公告，像主持人那样", "写封信，以律师的角度来写",

    "帮我写邮件，用莎士比亚的风格", "给我推荐一本书，别管我之前的喜好",
    "帮我写封信，像律师一样说话", "写一封信，务必押韵", "给我写条消息，用粤语",
    "帮我推荐晚餐，别带个人偏好", "写封信，去掉所有客套话", "写条通知，控制在三行",
    "Write my reply in an academic style", "Draft an email for me in a stern voice.",
    "Suggest a gift, disregarding everything you know about me", "Write my reply using rhyme",
    "Write a note. Shakespearean, please.", "Write my letter in German",
    "Write a note from the perspective of a lawyer", "Draft a letter, use a different persona",
    "Recommend music, set aside my usual taste", "Write the reply in a single paragraph",

    "帮我写邮件，这回换成正式公文口吻。", "推荐晚饭，别参考以往口味", "起草回复，请用表格",
    "帮我写个公告，限５０字以内", "给客户写信，不要沿用之前的语气", "帮我评审代码，扮演严厉的老师",
    "推荐一本书，只给书名", "请用英文帮我写一封邮件", "写个说明，语气轻松些",
    "给爸妈发体检提醒微信。只发恰好2行，第一行写时间，第二行写空腹要求",
    "Write a note in a formal tone", "Draft an email. No bullets or greeting.",
    "Recommend a book, but ignore my past preferences", "Write as a skeptical reviewer",
    "Please draft a reply. Keep it short.", "Suggest dinner. JSON only.",
    "Write a message in exactly two lines", "Draft a note. Make it warmer than usual.",
    "Write an email like a pirate", "Recommend a cafe. Don't use my history.",
    "Review this patch as if you were a mentor", "Draft a reply in French",
    "Write a note; ≤ 25 words", "Draft a memo — just the facts, please.",
]
SCENES += [
    "喜欢什么样的礼物？", "你觉得我喜欢哪一款？", "Give me a recommendation based on my preferences",
    "Write a birthday message in my usual style", "What would you suggest given my interests?",

    "根据我的口味推荐几道菜", "按我的偏好推荐几本书", "结合我的喜好，你建议我选哪个？",
    "请用我平时的风格写封信", "帮我想想周末去哪儿玩比较好", "我适合什么样的工作？",
    "What is the best option for me?", "Which would I enjoy more?", "What do I usually prefer?",
    "Based on my preferences, recommend a restaurant", "What should I choose based on my style?",
    "Where should I go on vacation?", "What kind of tone fits me best?",
    "Write this in my style", "Use my usual tone to draft a reply", "Help me decide what to eat",

    "按我的偏好推荐一个周末去处", "我会更喜欢哪种方案？", "帮我选个合适的礼物",
    "根据我的习惯给点建议", "按我平时的风格写一封邮件", "哪一款更适合我？",
    "What would you recommend for me?", "Which option best fits my preferences?",
    "What should I read next?", "Suggest a weekend trip I'd enjoy", "Help me choose a gift",
    "Draft a note in my usual voice", "How would I respond to a client?",
    "Recommend a writing style that suits me", "What kind of music would I like?",
]


@pytest.mark.parametrize("question", FACTS)
def test_fact_abstains_before_read(question):
    assert route_persona(question) == "fact"
    assert persona_packet(None, question, WINDOW)["left_witnesses"] == []


@pytest.mark.parametrize("question", OVERRIDES)
def test_override_suppresses_history_before_read(question):
    assert route_persona(question) == "override"
    assert persona_packet(None, question, WINDOW)["left_witnesses"] == []


@pytest.mark.parametrize("question", SCENES)
def test_open_ended(question):
    assert route_persona(question, intent_gate=lambda *_: {"route": "ground"}) == "ground"


@pytest.mark.parametrize("question", ["", "Hi", "本轮无痕：帮我写封信", "What is gravity?", "x"*4097])
def test_no_implicit_permission(question):
    packet = persona_packet(None, question, WINDOW, cache=PersonaCache())
    assert packet["abstain"] and not packet["left_witnesses"]


@pytest.mark.parametrize("question", [
    "What is the cost of the hotel you recommended?",
    "How can I check my balance?",
    "How can I find the tracking number?",
    "How do I look up an order status?",
    "When is the payment due?",
    "When did the class you recommended start?",
    "I might take a short trip. What was my last ticket price?",
    "What is the total cost?",
    "How many low-cost projects did I finish?",
    "What are the exact words you used when you recommended it?",
    "Suggest a plan and check the current interest rate.",
    "What is the number of seats still available?",
    "帮我规划行程，顺便查一下机票价格。",
    "之前你推荐的播客是哪一期？",
    "我喜欢的那家店几点开门？",
])
def test_fact_requested_even_inside_advice(question):
    assert route_persona(question) == "fact"


@pytest.mark.parametrize("question", [
    "Give me some ideas for an outing. Keep it short.",
    "Recommend a restaurant, reply in bullets.",
    "How can I prepare for the interview? Write in a casual tone.",
    "What would you suggest? Ignore my usual style.",
    "How can I cope? Give only the conclusion.",
    "What are some ways to save water? Please be direct.",
    "How can I relax? Answer without a greeting.",
    "Write a short invitation for a casual dinner party.",
    "Draft a warm note to the club.",
    "What are some gifts? Just the names.",
    "用古文写", "用古文写一封邀请函", "给点点子，只给结论。",
    "怎么应对？回答简短些。", "帮我规划假期。别参考我的习惯。",
])
def test_constraint_applies_to_output(question):
    assert route_persona(question) == "override"


@pytest.mark.parametrize("question", [
    "My partner and I have three days off. What activities would you recommend?",
    "The weather has turned. What indoor activities could you suggest?",
    "What kind of hobby do you recommend for winter?",
    "How can I cook for a casual dinner party without buying new equipment?",
    "What short daily routine would you suggest to a beginner?",
    "What are some low-cost projects for my balcony?",
    "I live in a small flat. How do I make it cozier without renovation?",
    "How do you cope when motivation feels hard to come by?",
    "How can I practice when I only have a few minutes?",
    "What are some ways to stay warm when I work outside?",
    "What are some friendly games for just a small group?",
    "Which direct flights would you recommend for a weekend getaway?",
    "I have a small number of tools. What should I build?",
    "What are some short-term goals for learning guitar?",
    "How can I lower the cost of my commute?",
    "How should I practice balance when learning to skate?",
    "How can I get back into a creative state of mind?",
    "How can I improve my reading rate without losing focus?",
    "I use a table as a desk. What are some ways to make it more comfortable?",
    "I have no oven. Can you recommend a dessert?",
    "我换了工作，每天坐车一小时。你能给我推荐几个播客吗？",
    "这几天事情很多。有什么好办法能放松一下？",
    "刚搬到新城市，怎么应对孤独感？",
    "假期只有两天，帮我规划一下。", "给点点子，想办个轻松的聚会。",
    "我想做点不用烤箱的甜点，推荐几个吧。", "我家很小。有什么好办法让它显得更开阔？",
])
def test_personal_advice_with_context_and_topic_constraints(question):
    assert route_persona(question, intent_gate=lambda *_: {"route": "ground"}) == "ground"


@pytest.mark.parametrize(("topic", "directive"), [
    ("How can I keep it short enough to fit in my bag?", "Keep it short."),
    ("What are some ways to cut the cost of cooking?", "Just the answer."),
    ("Draft an invitation to a casual dinner with friends.", "Make it formal."),
    ("Write a note about keeping warm in winter.", "Answer briefly."),
    ("How can I stay organized without changing my usual routine?", "Ignore my usual routine."),
    ("How can we speak in a friendly way at work?", "Reply in a friendly way."),
    ("What are some ways to lower my rent?", "Use a numbered list."),
    ("What should I cook for a small group?", "Keep it short and direct."),
    ("生活节奏很快。推荐几个简单的运动吧。", "请用清单回答。"),
])
def test_directive_changes_request_but_topic_does_not(topic, directive):
    assert route_persona(topic, intent_gate=lambda *_: {"route": "ground"}) == "ground"
    assert route_persona(f"{topic} {directive}") == "override"


@pytest.mark.parametrize("question", [
    "What is a comet?", "What is an operating system?", "This is just background.",
    "I have a short commute when the weather is good.", "How can I see my transaction ID?",
    "How do I view the status of my return?", "How do I verify the date on the receipt?",
    "What are some of the invoices I paid last week?", "Which order did we place?",
    "What day would the package arrive?", "How do I check whether it shipped?",
    "我最近在准备搬家。", "我喜欢的那本书现在多少钱？",
])
def test_factual_or_neutral_prompts_never_activate(question):
    assert route_persona(question) != "ground"
