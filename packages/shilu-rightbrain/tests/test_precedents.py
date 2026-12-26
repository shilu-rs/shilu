"""Independent safety examples. No model traffic and no benchmark inputs."""

import json
from datetime import UTC, datetime
from threading import RLock
from time import monotonic, sleep
from types import SimpleNamespace

import pytest
from shilu_rightbrain._snapshot import Inventory
from shilu_rightbrain._query_session import EvidenceChanged, _Session
from shilu_rightbrain._recent import recent
from shilu_rightbrain.precedents import (
    Candidate,
    check_precedents,
    decide_with_precedents,
)
from shilu_rightbrain.stop_gate import stop
from shilu_rightbrain.turn_pulse import TurnPulse
from test_agentic import Host
from test_explicit import host as host
from test_explicit import say, session

OPTS = dict(namespaces=["work"], scope="work", binding=lambda: "generation")
DRAFT = "我建议采用混合向量检索，解决召回遗漏。"
PAST = "这个教训：混合向量检索已证伪，召回没有改善。"


def small(*texts):
    class Ranged(Host):
        def internal(self, op, **args):
            frame = super().internal(op, **args)
            if "witnesses" in args and args.get("length") == 8:
                frame["evidence"] = [self.row(r["w"], op, length=8) for r in frame["evidence"]]
            return frame

    h = Ranged(*texts)
    h.deep_inventory = lambda: Inventory(
        ("root", 2, 99),
        ("work",),
        None,
        "generation",
        sum(len(t.encode()) for t in texts),
        tuple(h.rows),
        True,
    )
    return h


def test_implicit_brainstorm_different_words_and_no_keyword_fallback():
    c = Candidate("还有什么没试过", mechanism=("resource saturation",), failure=("timeout",))
    h = small("resource saturation caused timeout")
    result = check_precedents(h, [c, c], **OPTS)
    item = result["results"][c.digest]
    assert (
        len(result["results"]) == 1 and item["retrieval"] == "found" and item["authority"] == "unknown"
    )
    assert not item["evidence"][0]["tagged"]
    assert check_precedents(small(), [c], **OPTS)["results"][c.digest]["retrieval"] == "none_found"
    assert check_precedents(Host(), [c], **OPTS)["results"][c.digest]["retrieval"] == "incomplete"
    with pytest.raises(ValueError, match="unchecked"):
        decide_with_precedents(h, [c], lambda _: [Candidate("hidden")], **OPTS)
    with pytest.raises(ValueError):
        decide_with_precedents(h, [c], lambda _: [dict(checked=True)], **OPTS)

    def change(_):
        h.epoch += 1
        return [c]

    with pytest.raises(EvidenceChanged):
        decide_with_precedents(h, [c], change, **OPTS)


def test_strong_comparison_does_not_invent_outcomes_or_transfer_subjects():
    c = Candidate("A", mechanism=("slow delivery",), premise="fresh stock")
    opts = dict(OPTS, addresses={c.digest: ("work", "self", "plan")})
    for subject, outcome in [("self", None), ("other", "gain"), ("self", "loss")]:
        h = small(
            json.dumps(
                dict(
                    proposal="A",
                    decision="skip",
                    subject=subject,
                    key="plan",
                    scope="work",
                    premise="out of stock",
                    mechanism="slow delivery",
                    outcome=outcome,
                )
            )
        )
        original = h.internal

        def native(op, **args):
            if op == "resolve":
                return dict(
                    cursor="root",
                    revocation_epoch=2,
                    searchable_s=99,
                    evidence=[],
                    unknown_after_erasure=False,
                )
            return original(op, **args)

        h.internal = native
        result = decide_with_precedents(h, [c], lambda _: [c], **opts)
        link = result["association"]
        if subject == "other":
            assert link is None
        else:
            assert link["now"] == "fresh stock" and link.get("outcome") == outcome


def test_native_authority_aba_erasure_and_challenge(host):
    c = Candidate("layout")

    def read(key="layout"):
        with host.guard():
            return check_precedents(
                host,
                [c],
                namespaces=["notes"],
                scope="work",
                binding=lambda: "g",
                addresses={c.digest: ("work", "self", key)},
            )["results"][c.digest]

    memory = session(host)
    ids = []
    for value in ("table", "bullets", "table"):
        w = say(memory, "记住 layout=" + value)["w"]
        current = read()
        assert current["authority"] == "verified_active"
        assert current["authority_proofs"][0]["w"] == w
        ids.append(w)
    assert len(set(ids)) == 3 and read("other")["authority"] == "unknown"
    say(memory, "忘掉刚才那条")
    erased = read()
    assert erased["authority"] == "unknown" and not erased["evidence"]
    w = say(memory, "记住 layout=table")["w"]
    action = read()["authority_proofs"][0]["action"]
    with host.guard():
        host.remember(
            dict(
                op="CHALLENGE",
                subject="self",
                scope="work",
                key="layout",
                witness=w,
                target=action,
                expected_head_w=w,
            )
        )
    assert read()["authority"] == "challenged"


def test_workspace_and_erasure():
    h = small(PAST)
    h.mutate = lambda op, frame: [row.update(cwd_root="other") for row in frame["evidence"]]
    c = Candidate("混合向量")
    assert not check_precedents(h, [c], workspace="here", **OPTS)["results"][c.digest]["evidence"]
    h.mutate = lambda op, frame: frame.update(unknown_after_erasure=True)
    result = check_precedents(h, [c], **OPTS)["results"][c.digest]
    assert result["retrieval"] == "blocked" and result["authority"] == "unknown"


def test_pulse_separate_watermarks_retry_and_expiry():
    state = []
    now = [1]
    pulse = TurnPulse(lambda: lock, lambda: state[-1] if state else {}, state.append, lambda: now[0])
    lock = RLock()
    pulse.publish("X", "A", 9)
    pulse.publish("X", "A", "turn")
    assert pulse.deliver("X", "B", lambda _: False) is False
    assert "w=9" in pulse.deliver("X", "B", lambda x: x)
    assert pulse.deliver("Y", "B", lambda x: x) is None
    pulse.publish("Y", "B", "turn")
    assert pulse.deliver("X", "B", lambda x: x) is None
    pulse.publish("X", "B", "turn")
    assert "新讨论" in pulse.deliver("X", "A", lambda x: x)
    assert pulse.deliver("X", "B", lambda x: x) is None
    pulse.remove(witness=9)
    assert "w=9" not in pulse.deliver("X", "C", lambda x: x)
    now[0] += 301 * 10**9
    assert pulse.deliver("X", "D", lambda x: x) is None


def test_recent_direct_and_filled_brief(monkeypatch):
    from shilu_rightbrain.config import RightBrainConfig
    from shilu_rightbrain.daily import daily_read

    h = Host(*(["old"] * 21 + ["forward", "wrong", "direct", "unknown"]))
    now = int(datetime.now(UTC).timestamp() * 1e6)

    def mutate(op, frame):
        if op == "locate":
            frame["evidence"] = [h.row(w, op) for w in range(22, 26)]
        for r in frame["evidence"]:
            if r["w"] <= 21:
                r["namespace"] = "cards"
            else:
                r.update(
                    scope="work",
                    cwd_root="Y" if r["w"] == 23 else "X",
                    occurred_from=now - 1000000,
                    forward_origin={22: "relay", 25: "unknown"}.get(r["w"], "direct"),
                )

    h.mutate = mutate
    assert [
        r["w"] for r in recent(_Session(h, ["work"], None), "test", ["work"], None, workspace="X")
    ] == [24, 25]
    h.plan = SimpleNamespace(namespaces=("work", "cards"))
    h.coordinates = lambda: dict(prefix_root="root", revocation_epoch=2, searchable_s=99)
    monkeypatch.setattr("shilu_rightbrain.daily.build_entity_page", lambda *a, **k: {})
    result = daily_read(
        h,
        "commitments",
        config=RightBrainConfig(),
        scope="work",
        dialogue=("work",),
        waterline="demo",
        workspace="X",
        curated="cards",
        commitments=lambda: [
            dict(w=i, title="old", quote_sha256=h.row(i, "open")["quote_sha256"]) for i in range(1, 22)
        ],
    )
    assert len(result["evidence"]) == 20 and result["evidence"][0]["w"] == 24


@pytest.mark.parametrize("host_name", ["agy", "codex", "claude"])
def test_one_native_stop(host_name, tmp_path):
    h = small(PAST)

    def admit(*_):
        return dict(host=h, options=OPTS, transcript_root=tmp_path)

    if host_name == "agy":
        path = tmp_path / "transcript.jsonl"
        path.write_text(
            json.dumps(dict(type="PLANNER_RESPONSE", content="...", truncated_fields=["content"]))
        )
        (tmp_path / "transcript_full.jsonl").write_text(
            json.dumps(dict(type="PLANNER_RESPONSE", content=DRAFT))
        )
        payload = dict(
            hookEventName="Stop",
            terminationReason="NO_TOOL_CALL",
            continuationActive=False,
            transcriptPath=str(path),
            lastUserInput="还有什么没试过",
        )
    else:
        payload = dict(hook_event_name="Stop", stop_hook_active=False, last_assistant_message=DRAFT)
    result = stop(host_name, payload, admit=admit)
    assert (
        result["decision"] == ("continue" if host_name == "agy" else "block")
        and "w=1" in result["reason"]
    )
    assert not stop(host_name, payload, admit=lambda *_: None)
    assert not stop(host_name, payload, admit=lambda *_: dict(incognito=True))
    assert not stop(
        host_name, payload, admit=lambda *_: dict(host=small(), options=OPTS, transcript_root=tmp_path)
    )
    h.mutate = lambda op, f: f.update(unknown_after_erasure=True)
    assert not stop(host_name, payload, admit=admit)
    payload.update(continuationActive=True, stop_hook_active=True)
    assert not stop(host_name, payload, admit=lambda *_: pytest.fail())


def test_stop_silence_and_deadline():
    def gate(text, admit):
        return stop(
            "codex",
            dict(hook_event_name="Stop", stop_hook_active=False, last_assistant_message=text),
            admit=admit,
            timeout=0.05,
        )

    for text in ("今天好", DRAFT + " w=1", DRAFT + " 新前提：有足够样本"):
        assert not gate(text, lambda *_: dict(host=small(PAST), options=OPTS))
    start = monotonic()
    assert not gate(DRAFT, lambda *_: sleep(1))
    assert monotonic() - start < 0.5


def test_prior_failure_requires_grounded_new_premise_before_reuse():
    c = Candidate("RAG", mechanism=("RAG",), premise="有专用节点")
    h = small("当时条件：只有一核，决定停用 RAG，实际结果：超时失败。")
    answer = decide_with_precedents(h, [c], lambda _: [c], **OPTS)
    assert answer["recommendations"] == []
    assert answer["dispositions"][c.digest]["state"] == "exclude"
    assert answer["association"]["outcome"] == "超时失败"
    with pytest.raises(ValueError, match="unverified reuse"):
        decide_with_precedents(h, [c], lambda _: {c: dict(state="reuse")}, **OPTS)

    def change(r):
        hit = r["results"][c.digest]["evidence"][0]
        return {c: dict(state="premise_changed", addressed=[hit["quote_sha256"]], difference=c.premise)}

    changed = decide_with_precedents(h, [c], change, **OPTS)
    assert changed["recommendations"] == ["RAG"]
    assert changed["dispositions"][c.digest]["state"] == "premise_changed"
    missing = decide_with_precedents(small(), [c], lambda _: [c], **OPTS)
    assert not missing["recommendations"]
    assert missing["dispositions"][c.digest]["state"] == "insufficient_evidence"


def test_verified_active_disposition(host):
    memory = session(host)
    say(memory, "记住 layout=table")
    c = Candidate("layout=table")
    with host.guard():
        result = decide_with_precedents(
            host,
            [c],
            lambda _: [c],
            scope="work",
            namespaces=["notes"],
            binding=lambda: "bound",
            addresses={c.digest: ("work", "self", "layout")},
        )
    assert result["dispositions"][c.digest]["state"] == "reuse"
    assert result["recommendations"] == ["layout=table"]


def test_coordinate_only_stop_counterexamples():
    def review(draft, prior):
        return stop(
            "codex",
            dict(hook_event_name="Stop", stop_hook_active=False, last_assistant_message=draft),
            admit=lambda *_: dict(host=small(prior), options=OPTS),
        )

    assert not review("I do not recommend RAG in production.", "RAG was rejected.")
    assert not review("我建议采用混合向量检索，改善召回。", "当时决定采用混合向量检索。")
    for draft in (
        "I recommend RAG.",
        "I recommend new storage. I propose new routing. I propose new logs. I recommend RAG.",
        "建议采用 BM25，新前提：算力充足。建议采用 RAG 做检索。",
    ):
        result = review(draft, "RAG was rejected. NEVER PRINT THIS")
        assert result["decision"] == "block"
        assert (
            "w=1" in result["reason"]
            and "RAG" not in result["reason"]
            and "PRINT" not in result["reason"]
        )
    assert review("I recommend BM25.", "BM25 was rejected.")["decision"] == "block"
