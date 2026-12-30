"""Host-supplied classifiers and coordinate selection against disposable native stores."""
from threading import Barrier, Event, Lock
import json
import pytest

from shilu_rightbrain.persona import PersonaCache, persona_packet, route_persona
from test_persona import OVERRIDES, FACTS
from test_persona_native import WINDOW, QUESTION, CANARY, check_packet, ingest, no_vectors, read, record


def answer(value):
    return {"answer": json.dumps(value)}


@pytest.mark.parametrize("question", FACTS + [
    "How can I locate the serial number on my invoice?", "What was the final price after tax?",
    "What is my remaining leave balance?", "When did the courier deliver it?",
    "这笔转账是什么时候到账的？", "上周退回了几件样品？", "查一下那份文件的编号。",
    "请把会议纪要中关于预算的原话发给我。", "昨晚演出的门票总共花了多少钱？",
])
def test_gate_cannot_promote_lookup(question):
    for gate in (None, lambda *args: answer({"route": "ground"})):
        assert route_persona(question, intent_gate=gate) != "ground"


@pytest.mark.parametrize("question", OVERRIDES)
def test_local_constraint_has_precedence(question):
    assert route_persona(question, intent_gate=lambda *args: {"route": "ground"}) == "override"


@pytest.mark.parametrize("question", ["本次无痕：帮我写封邮件", "incognito: suggest a movie", "开启无痕", "", "x"*4097])
def test_never_send_private_turn(question):
    assert route_persona(question, intent_gate=lambda *_: pytest.fail("sent private turn")) == "silent"


@pytest.mark.parametrize("response", [
    None, {}, {"route": ["ground"]}, {"route": "Ground"}, {"route": True}, {"route": "maybe"},
    {"route": "ground", "because": "text"}, {"answer": '{"route":"fact","route":"ground"}'},
    {"answer": '{"route":"ground"}', "tool_calls": ["invalid"]}, {"answer": 'not JSON'},
])
def test_malformed_gate_never_falls_back_to_ground(response):
    assert route_persona(QUESTION, intent_gate=lambda *_: response) == "silent"


def test_gate_timeout(monkeypatch):
    from shilu_rightbrain import _persona_intent
    monkeypatch.setattr(_persona_intent, "GATE_TIMEOUT", .03)
    completed = Event()
    def slow(*args):
        completed.wait(2)
        return {"route": "ground"}
    try:
        assert route_persona(QUESTION, intent_gate=slow) == "silent"
    finally:
        completed.set()


def test_host_only_sees_turn_and_direct_never_selects(store):
    message = "Any thoughts on this?"
    text = CANARY + "a" * (36000 - len(CANARY.encode()))
    ingest(store, record(text))
    calls = []
    def classify(phase, messages, options, images):
        calls.append(phase)
        assert not images and not options
        assert messages[1:] == [dict(role="user", content=message)]
        assert CANARY not in json.dumps(messages, ensure_ascii=False)
        return answer({"route": "ground"})
    with read(store) as reader:
        cache = PersonaCache()
        for _ in range(2):
            packet = persona_packet(reader, message, WINDOW, cache=cache, intent_gate=classify,
                                    selector=lambda *_: pytest.fail("direct selector call"))
            assert packet["mode"] == "direct_36k" and packet["corpus_user_bytes"] == 36000
            assert packet["selector_calls"] == packet["selector_input_bytes"] == packet["selector_ms"] == 0
            assert "".join(r["text"] for r in packet["left_witnesses"]) == text
        assert len(calls) == 2
        for route in ("silent", "override", "fact"):
            n = reader.calls
            result = persona_packet(reader, QUESTION, WINDOW, cache=cache, intent_gate=lambda *_: {"route": route})
            assert result["reason"] == route and not result["left_witnesses"] and not cache._body
            assert reader.calls == n


def forget(store, w):
    args = ("forget", "--format", "json", "--witness", str(w))
    receipt = json.loads(store.run(*args, "--expected", json.loads(store.run(*args))["plan"]))
    assert receipt["keys_destroyed"] == 1 and receipt["projections_purged"]
    return receipt["epoch"]


def test_half_megabyte_scoped_selection_then_erasure(store, monkeypatch):
    markers = ("Early-721", CANARY, "Late-349")
    early, middle, late = ["p" * 3000 + marker for marker in markers]
    pad = [record("z" * 2500, session_tag=f"{i:064x}") for i in range(200)]
    rows = [record(early), *pad[:100], record(middle), *pad[100:], record(late)]
    ids = ingest(store, *rows, record("other scene", topic_tag="d"*64), record("assistant", speaker="assistant"),
                 record("other workspace", cwd_root="b"*20), record("other grant", namespace="public"))
    selected = [ids[i] for i in (0, 101, 202)]
    corpus = sum(len(r["text"].encode()) for r in rows)
    barrier, lock = Barrier(2, timeout=10), Lock()
    seen, requests = [], []
    cache = PersonaCache()
    def selector(phase, messages, options, images):
        assert not images and not options
        data = json.loads(messages[1]["content"])
        assert data["question"] == QUESTION
        batch = data["records"]
        assert all(set(r) >= {"w", "text", "parts", "speaker", "actor"} for r in batch)
        with lock:
            seen.append(batch)
            parallel = len(seen) <= 2
        if parallel:
            barrier.wait()
        return answer({"selected_w": [r["w"] for r in batch if r["text"].endswith(markers)]})

    with read(store) as reader:
        original = reader.internal
        def trace(op, **kwargs):
            if op == "open" and seen:
                requests.extend(kwargs.get("witnesses", [kwargs.get("witness")]))
            return original(op, **kwargs)
        monkeypatch.setattr(reader, "internal", trace)
        before = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, selector=selector, cache=cache)
        check_packet(before, [early, middle, late])
        assert before["mode"] == "long_select" and before["cache"] == "bypass" and not cache._body
        assert before["selector_calls"] == len(seen) > 2 and before["selector_ms"] > 0
        assert before["selector_input_bytes"] == corpus
        assert before["corpus_user_bytes"] == corpus + len("other sceneother workspace")
        assert sorted(r["w"] for b in seen for r in b) == ids[:203]
        assert requests == selected == before["selected_ws"]
        epoch = forget(store, selected[1])
        seen.clear()
        requests.clear()
        after = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, selector=selector, cache=cache)
        check_packet(after, [early, late])
        assert after["revocation_epoch"] == epoch > before["revocation_epoch"]
        assert requests == selected[::2] == after["selected_ws"]
        assert CANARY not in json.dumps([seen, after], ensure_ascii=False)
        assert not cache._body
        no_vectors(store)


@pytest.mark.parametrize("size", [36001, 500000, 2000001])
def test_oversize_before_open(store, monkeypatch, size):
    ingest(store, *(record("a" * min(10000, size-i)) for i in range(0, size, 10000)))
    with read(store) as reader:
        original = reader.internal
        def index_only(op, **kwargs):
            assert op == "locate"
            return original(op, **kwargs)
        monkeypatch.setattr(reader, "internal", index_only)
        reject = lambda *_: pytest.fail("selector outside bounds")
        packet = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, selector=reject if size > 2000000 else None)
        assert packet["reason"] == "oversize" and packet["selector_calls"] == 0
        assert packet["corpus_user_bytes"] == size


@pytest.mark.parametrize("mutation", ["forget", "append"])
def test_during_selection_mutation_is_not_deliverable(store, mutation):
    ids = ingest(store, record(CANARY), record("x" * 38000))
    def mutate(*args):
        if mutation == "forget":
            forget(store, ids[0])
        else:
            ingest(store, record("append", namespace="public"))
        return {"selected_w": [ids[0]]}
    with read(store) as reader:
        result = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, selector=mutate)
        assert result["reason"] == "unverified" and result["selector_calls"] == 1
        assert not result["left_witnesses"] and not result["selected_ws"]


@pytest.mark.parametrize("case", ["empty", "duplicate", "float", "bool", "string", "foreign", "extra",
                                  "timeout", "bad_json", "duplicate_key", "wrong_chunk"])
def test_integer_only_or_abstain(store, case):
    ids = ingest(store, record("a" * 38000), record("b" * 38000), record("excluded", topic_tag="c"*64))
    def invalid(phase, messages, options, images):
        batch = json.loads(messages[1]["content"])["records"]
        first = batch[0]["w"]
        if case == "timeout":
            raise TimeoutError()
        if case == "bad_json":
            return {"answer": "Here are the IDs"}
        if case == "duplicate_key":
            return {"answer": '{"selected_w":[],"selected_w":[]}'}
        if case == "extra":
            return {"selected_w": [first], "summary": "invented"}
        values = dict(empty=[], duplicate=[first, first], float=[float(first)], bool=[True],
                      string=[str(first)], foreign=[ids[-1]],
                      wrong_chunk=[ids[0]])
        return answer({"selected_w": values[case]})
    with read(store) as reader:
        result = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, selector=invalid)
        assert result["reason"] == ("empty" if case == "empty" else "unverified")
        assert result["selector_calls"] > 0 and not result["selected_ws"]
        assert result["abstain"] and not result["left_witnesses"] and "invented" not in str(result)


def test_small_curated_pair_uses_same_selector_and_budget(store):
    chosen = ["x" * 3000, "文" * 1000]
    rows = [chosen[0], "remaining text", chosen[1]]
    ids = ingest(store, *map(record, rows))
    cache = PersonaCache()
    def select(*_):
        return answer({"selected_w": ids[::2]})
    with read(store) as reader:
        direct = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, selector=select, cache=cache)
        check_packet(direct, rows)
        assert direct["mode"] == "direct_36k" and not direct["selector_calls"]
        old = cache._body
        options = dict(selector=select, always_select=True, cache=cache)
        packet = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, max_selected_bytes=6000, **options)
        check_packet(packet, chosen)
        assert packet["mode"] == "long_select" and packet["selector_calls"] == 1
        assert not any(old) and not cache._body and packet["selected_ws"] == ids[::2]
        assert sum(r["length"] for r in packet["left_witnesses"]) == 6000
        check_packet(persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, max_selected_bytes=5999, **options), chosen[:1])
        for cap in (2999, 0, 36001, True, 6000.0):
            result = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, max_selected_bytes=cap, **options)
            assert result["abstain"] and not result["left_witnesses"]
        assert persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, always_select=True)["abstain"]


def test_exact_long_limit_and_split_capture_reopens_whole_capture(store, monkeypatch):
    first = "x" * 4096 + "y" * 4096 + CANARY
    padding = 2000000 - len(first.encode())
    ids = ingest(store, record(first), *(record("z" * min(20000, padding-i)) for i in range(0, padding, 20000)))
    with read(store) as reader:
        selected, opened = Event(), []
        original = reader.internal
        def trace(op, **kwargs):
            if selected.is_set() and op == "open":
                opened.extend(kwargs.get("witnesses", [kwargs.get("witness")]))
            return original(op, **kwargs)
        def selector(phase, messages, options, images):
            records = json.loads(messages[-1]["content"])["records"]
            selected.set()
            return {"selected_w": [r["w"] for r in records if CANARY in r["text"]]}
        monkeypatch.setattr(reader, "internal", trace)
        result = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, selector=selector)
        assert result["corpus_user_bytes"] == result["selector_input_bytes"] == 2000000
        assert result["selected_ws"] == opened == ids[:3]
        check_packet(result, ["x" * 4096, "y" * 4096, CANARY])


def test_unsafe_history_is_never_sent(store):
    ingest(store, record("z"*38000), record("<private>hidden</private>"))
    with read(store) as reader:
        result = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, selector=lambda *_: pytest.fail("private input"))
        assert result["abstain"] and result["selector_calls"] == 0


def test_tampered_reopen_drops_selection(store, monkeypatch):
    ids = ingest(store, record(CANARY), record("z"*38000))
    selecting = Event()
    def select(*_):
        selecting.set()
        return {"selected_w": ids[:1]}
    with read(store) as reader:
        original = reader.internal
        def tamper(op, **kwargs):
            frame = original(op, **kwargs)
            if selecting.is_set() and op == "open":
                frame["evidence"][0]["text"] = "malformed"
            return frame
        monkeypatch.setattr(reader, "internal", tamper)
        result = persona_packet(reader, QUESTION, WINDOW, intent_gate=lambda *_: {"route": "ground"}, selector=select)
        assert result["selector_calls"] == 1 and result["reason"] == "unverified"
        assert not result["selected_ws"] and not result["left_witnesses"]


def test_host_callbacks_can_clear_cache(store):
    ids = ingest(store, record(CANARY))
    cache = PersonaCache()
    def call(phase, *_):
        if not cache._lock.acquire(timeout=.1):
            raise RuntimeError("host would block on cache.clear()")
        cache._lock.release()
        cache.clear()
        return {"route": "ground"} if phase == "intent" else {"selected_w": ids}
    with read(store) as reader:
        packet = persona_packet(reader, QUESTION, WINDOW, intent_gate=call, selector=call,
                                always_select=True, cache=cache)
        check_packet(packet, [CANARY])
