"""Packet-level regressions for long conversations and multi-block selection."""
import json

import pytest

from rfc002_store import Corpus, T, event
from shilu_rightbrain._coord_select import select_coordinates
from shilu_rightbrain.causal import causal_advice
from shilu_rightbrain.on_demand import _examples, redial_predict


def test_tail_recalls_whole_dialogues_beyond_six(binary, tmp_path):
    prefix = "I used to like predictable endings. " * 150
    preference = "Actually, no more of those. I'd love a Kintsugi documentary."
    question = prefix + "\n" + preference
    match = "Kintsugi " + "陶艺" * 750 + " with a quiet ending."
    background = [f"predictable endings {i} " + "客" * 200 for i in range(32)]
    with Corpus(binary, tmp_path, [event(t) for t in [*background, match]]).reader() as host:
        def predict(messages):
            content = messages[1]["content"]
            assert question in content and match in content
            assert sum(len(m["content"].encode()) for m in messages) <= 16_000
            assert not any(t[:30] in content and t not in content for t in background)
            return {"movies": ["Ceramics (2020)"]}
        result = redial_predict(host, 71, question, predict, namespace="test", on_demand=True)
    assert len(result["selected_w"]) > 6 and 33 in result["selected_w"]
    assert result["qi"] == 71 and result["derived_bytes_to_reader"] == 0


def test_oversize_redial_keeps_latest_utf8_turn_and_reports_omission(binary, tmp_path):
    latest = "不想看战争片，想看《海上钢琴师》。"
    question = "用户：随便聊聊。\n" * 1300 + latest
    with Corpus(binary, tmp_path, [event("海上钢琴师 电影推荐")]).reader() as host:
        def predict(messages):
            assert sum(len(m["content"].encode()) for m in messages) <= 16_000
            assert latest in messages[1]["content"] and "海上钢琴师 电影推荐" in messages[1]["content"]
            return {"movies": []}
        result = redial_predict(host, 1, question, predict, namespace="test", on_demand=True)
        assert result["omitted_question_bytes"] > 0


def test_multilingual_probes_keep_late_negation_and_contractions():
    class ProbeLog:
        def locate(self, query, limit):
            probes.add(query)
            return []
        def read(self, ids):
            return []
    probes = set()
    query = "first few words here, café: not no never don't 别 不 不要 推荐科幻片。"
    _examples(ProbeLog(), query, 16000)
    assert {"café", "not", "no", "never", "don't", "别", "不", "不要", "推荐科幻片"} <= probes
    probes.clear()
    _examples(ProbeLog(), "我不要惊悚片，别推荐这部。", 16000)
    assert {"不", "不要", "别"} <= probes


def test_global_merge_eight_blocks_obeys_bytes_and_local_rank():
    # 8 x 64,000 bytes. Each chunk proposes 6,000 bytes, in reverse coordinate order.
    rows = [dict(w=3*i+j, text="字"*1000 if j != 3 else "x"*58000)
            for i in range(8) for j in (1, 2, 3)]
    def choose(stage, messages, options, images):
        a, b, _ = json.loads(messages[1]["content"])["records"]
        return {"selected_w": [b["w"], a["w"]]}
    stats = {}
    def run():
        return select_coordinates("q", rows, choose, guard=lambda: None, stats=stats, budget=36000)
    ids = run()
    assert ids == run()
    assert stats["selector_calls"] == 8 and stats["selector_input_bytes"] == 512000
    assert len(set(ids)) == 12 and sum(len(rows[w-1]["text"].encode()) for w in ids) == 36000
    assert ids == [3*i+2 for i in range(8)] + [3*i+1 for i in range(4)]


@pytest.mark.parametrize("selector", [None, lambda *_: {"selected_w": []}])
def test_b0_and_latest_have_reserved_space_even_if_selector_omits_latest(binary, tmp_path, selector):
    base = [f"Portland freight old note {i}" for i in range(8)]
    decision = "Portland freight: just Mondays, please."
    latest = "Portland freight is fine any day now."
    rows = [event(t, T+i, "ops") for i, t in enumerate(base)]
    rows += [event(decision, T+10), event("Portland freight " + "x"*340, T+11),
             event(latest, T+12), event("Portland freight office closes soon", T+13, "ops"),
             event("Boston freight billing", T+14)]
    want = (*base, decision, latest)
    budget = sum(len(t.encode()) for t in want) + int(selector is not None)
    def generate(records):
        texts = tuple(r["text"] for r in records)
        assert texts == want
        return {"draft": texts[-1]}
    with Corpus(binary, tmp_path, rows).reader() as host:
        got = causal_advice(host, "Portland", "freight", generate, namespace="test", actor="author",
                            budget=budget, anchor_w=9, selector=selector,
                            base_rows=[dict(w=w, text="untrusted") for w in (*range(1, 10), 13)])
    assert got["selected_w"] == [*range(1, 10), 11] and got["derived_bytes_to_reader"] == 0


def test_latest_reserved_when_selector_prefers_old_background(binary, tmp_path):
    calls = []
    def select(*args):
        calls.append(True)
        return {"selected_w": [2]}
    texts = ["Osaka docks " + word for word in ("weekdays", "old", "weekends")]
    with Corpus(binary, tmp_path, [event(t, T+i) for i, t in enumerate(texts)]).reader() as host:
        got = causal_advice(host, "Osaka", "docks", lambda items: {"draft": items[-1]["text"]},
                            namespace="test", actor="author", budget=len(texts[0]+texts[-1])+1,
                            selector=select)
    assert calls and got["selected_w"] == [1, 3]
