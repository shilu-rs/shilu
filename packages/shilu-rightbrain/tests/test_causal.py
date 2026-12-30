"""Disposable native stores only. No model, network or external fixture."""
from concurrent.futures import ThreadPoolExecutor
import json
import shutil
from threading import Event

import pytest

from shilu_rightbrain.causal import causal_advice
from shilu_rightbrain.native_reader import EvidenceChanged

from rfc002_store import Corpus, T, event


def advise(host, generate, entity="Kyoto", topic="shipping", **kwargs):
    return causal_advice(host, entity, topic, lambda rows: generate(tuple(r["text"] for r in rows)), namespace="test", actor="author", **kwargs)


def draft(originals):
    return {"draft": originals[-1]}


@pytest.mark.parametrize("chinese", [False, True])
def test_non_bleed_and_distinct_negative_controls(binary, tmp_path, chinese):
    cities = ("Osaka Kyoto Nagoya Sapporo Fukuoka Busan Incheon Daegu Taipei Kaohsiung "
              "Penang Kuching Cebu Davao Hanoi Perth Adelaide Hobart").split()
    if chinese:
        cities = "大阪 京都 名古屋 札幌 福冈 釜山 仁川 大邱 台北 高雄 槟城 古晋 宿务 达沃 河内 珀斯 阿德莱德 霍巴特".split()
    assert len(set(cities)) == 18
    topic = "收货" if chinese else "dock hours"
    pairs, rows = {}, []
    for i, city in enumerate(cities):
        a, b = ((f"{city}那边收货就排工作日上午吧，周末没人。", f"对了，{city}收货周六也有人了，照约就行。")
                if chinese else (f"For {city} dock hours let's stick to weekdays, yeah?",
                                 f"Turns out Saturdays work fine too for {city} dock hours. Go ahead."))
        pairs[city] = (a, b)
        rows.extend([event(a, T+i), event(b, T+500+i), event(f"{city} directory", T+600+i)])
        rows.extend(event(f"{city} {topic} routine {j}", T+100+j, "ops") for j in range(19))
    controls = [f"{city}-{partner}" for city in cities for partner in
                ("Bluebird", "Starling", "Osprey", "Sparrow", "Puffin", "Swift")]
    assert len(set(controls)) == len(controls) >= 99
    rows.extend(event(f"{org} {topic} directory", T+900, "ops") for org in controls)
    with Corpus(binary, tmp_path, rows).reader() as host:
        for city, pair in pairs.items():
            seen = []
            result = advise(host, lambda texts: seen.append(texts) or draft(texts), city, topic,
                            budget=sum(len(s.encode()) for s in pair))
            assert seen == [pair]
            assert result["draft"] == pair[1] and result["derived_bytes_to_reader"] == 0
        for org in controls:
            assert advise(host, pytest.fail, org, topic) is None
    assert not list(tmp_path.rglob("*.vec"))


def test_paged_scope_and_actor_time_priority(binary, tmp_path, monkeypatch):
    first = "Kyoto shipping, " + "周三" * 800
    last = "Kyoto shipping is fine on Friday too."
    rows = [event(first), event("Kyoto shipping prior", T-1, observed=T+901),
            event("Kyoto shipping same instant"), event("Kyoto shipping old import", T-2, observed=T+903),
            event("Kyoto shipping other", T+99, namespace="other"), event("NewKyoto shipping", T+55),
            event("Kyoto shipping rates", T+999, "ops"), event("Kyoto packing", T+77)]
    rows.extend(event(f"Kyoto shipping registry {i}", T+10+i, "ops") for i in range(580))
    rows.append(event(last, None, observed=T+700))
    with Corpus(binary, tmp_path, rows).reader() as host:
        requests, call = [], host.internal
        def trace(op, **kw):
            # Exercise a host that returns only the first KiB on batch opens.
            if op == "open" and "witnesses" in kw:
                kw["length"] = min(1024, kw["length"])
            requests.append((op, kw))
            return call(op, **kw)
        monkeypatch.setattr(host, "internal", trace)
        seen = []
        got = advise(host, lambda texts: seen.append(texts) or draft(texts), anchor_w=1,
                     budget=len((first + last).encode()))
        assert seen == [(first, last)] and got["selected_w"] == [1, len(rows) + 1]
        pages = [kw for op, kw in requests if op == "locate"]
        assert all(p["query"] == "Kyoto" and p["fields"] == "index" and p["order"] == "scan" for p in pages)
        assert any(p["start"] >= 512 and p["cursor"] and p.get("time_from") == T+1 for p in pages)
        assert any(op == "open" and kw.get("offset", 0) >= 1024 for op, kw in requests)
        assert advise(host, pytest.fail, anchor_w=6) is None


@pytest.fixture
def corpus(binary, tmp_path):
    return Corpus(binary, tmp_path, [event("Kyoto shipping on Monday"), event("Kyoto shipping " + "x"*100, T+1),
                                     event("Kyoto shipping on Tuesday", T+2)])


def test_selector_reopens_only_selected_at_pin(corpus, monkeypatch):
    with corpus.reader() as host:
        after, seen = [], []
        call = host.internal
        def trace(op, **kw):
            if op == "open":
                after.extend(kw["witnesses"] if "witnesses" in kw else [kw["witness"]])
            return call(op, **kw)
        def select(stage, messages, schema, tools):
            assert stage == "select.0" and not tools
            assert 3 in {r["w"] for r in json.loads(messages[1]["content"])["records"]}
            monkeypatch.setattr(host, "internal", trace)
            return {"selected_w": [3]}
        result = advise(host, lambda texts: seen.append(texts) or draft(texts), selector=select, budget=60)
        assert result["selected_w"] == [1, 3] and set(after) == {1, 3}
        assert seen == [("Kyoto shipping on Monday", "Kyoto shipping on Tuesday")]
        assert advise(host, pytest.fail, budget=25) is None
        assert advise(host, draft, selector=pytest.fail)["selected_w"] == [1, 2, 3]


@pytest.mark.parametrize("bad", [{"selected_w": x} for x in ([True], [2.0], [3, 3], [999], ["3"], [1])]
                         + [{"selected_w": [3], "draft": "injected"}])
def test_selector_fail_closed(corpus, bad):
    with corpus.reader() as host, pytest.raises(ValueError):
        advise(host, pytest.fail, selector=lambda *_: bad, budget=60)


def test_oversize_valid_coordinate_skipped_without_losing_latest(corpus):
    with corpus.reader() as host:
        result = advise(host, draft, selector=lambda *_: {"selected_w": [2]}, budget=60)
        assert result["selected_w"] == [1, 3]


@pytest.mark.parametrize("key", ["auto_execute", "shell_cmd", "tool_call", "tool_calls", "action"])
def test_release_blocks_actions(corpus, key):
    with corpus.reader() as host, pytest.raises(ValueError):
        advise(host, lambda _: {"draft": "pending", key: True})


def test_no_swallowed_assertions(corpus):
    def bug(_):
        raise AssertionError("generator bug")
    with corpus.reader() as host, pytest.raises(AssertionError, match="generator bug"):
        advise(host, bug)


def test_live_forget_cancels_pending_and_snapshot_rollback(corpus):
    backup = corpus.db.with_suffix(".before")
    shutil.copy2(corpus.db, backup)
    pending, finish = Event(), Event()
    delivered = []
    def generate(originals):
        result = {"draft": originals[0]}
        pending.set()
        assert finish.wait(20)
        return result
    def release():
        with corpus.reader() as host:
            delivered.append(advise(host, generate))
    with ThreadPoolExecutor(max_workers=1) as pool:
        task = pool.submit(release)
        try:
            assert pending.wait(20)
            corpus.forget()
        finally:
            finish.set()
        with pytest.raises(EvidenceChanged):
            task.result(timeout=20)
    assert delivered == []
    with corpus.reader() as host:
        probe = host.internal("locate", query="Kyoto", fields="index", order="scan")
        assert probe["revocation_epoch"] == 1 and {row["w"] for row in probe["evidence"]} == {2, 3}
    shutil.copy2(backup, corpus.db)
    restored = []
    with pytest.raises(EvidenceChanged), corpus.reader() as host:
        delivered.append(advise(host, lambda texts: restored.extend(texts) or draft(texts)))
    assert restored == delivered == []


def test_strict_time_and_multiword_anchor(binary, tmp_path):
    rows = [event("Port Hope dock hours", None, observed=10),
            event("Port Hope dock hours earlier", 9, observed=100),
            event("Port Hope dock hours simultaneous", 10, observed=200),
            event("Port Hope dock hours same observation", None, observed=10),
            event("Port Hope dock hours, weekends are good", 11),
            event("Port Hopeful dock hours", 12), event("Port dock hours", 13),
            event("Hope dock hours", 14), event("Port Hope dock labels", 15),
            event("Port Hope dock hours unknown clock", None),
            event("Port Hope dock hours <private>excluded</private>", 17)]
    with Corpus(binary, tmp_path, rows).reader() as host:
        got = advise(host, draft, "Port Hope", "dock hours", anchor_w=1)
        assert got["selected_w"] == [1, 5]
        assert advise(host, draft, "Port Hope", "dock hours", anchor_w=10) is None
        assert advise(host, draft, "Port Hope", "dock hours", anchor_w=6) is None


def test_selector_revocation_stops_reader(corpus):
    def revoke(*_):
        corpus.forget(2)
        return {"selected_w": [3]}
    with corpus.reader() as host, pytest.raises(EvidenceChanged):
        advise(host, pytest.fail, budget=60, selector=revoke)


def test_release_rejects_changed_native_proofs(corpus, monkeypatch):
    with corpus.reader() as host:
        call = host.internal
        def changed(op, **kw):
            frame = call(op, **kw)
            if op == "open" and kw.get("length") == 8:
                frame["evidence"][0]["actor"] = "other"
            return frame
        monkeypatch.setattr(host, "internal", changed)
        with pytest.raises(EvidenceChanged, match="actor changed"):
            advise(host, draft)


def test_corrupt_continuation_never_reaches_reader(binary, tmp_path, monkeypatch):
    with Corpus(binary, tmp_path, [event("Kyoto shipping " + "a" * 3000)]).reader() as host:
        call = host.internal
        def corrupt(op, **kw):
            if op == "open" and "witnesses" in kw:
                kw["length"] = min(1024, kw["length"])
            frame = call(op, **kw)
            if kw.get("offset"):
                frame["evidence"][0]["range_sha256"] = "0" * 64
            return frame
        monkeypatch.setattr(host, "internal", corrupt)
        with pytest.raises(EvidenceChanged, match="invalid evidence range"):
            advise(host, pytest.fail)
