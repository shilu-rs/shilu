"""Regression checks for per-step search budgets and native handles."""
import pytest
from shilu_rightbrain.agentic import Direct, preview
from shilu_rightbrain.query import EvidenceChanged
from test_agentic import Host, read, script, seed, state


def test_search_paginates_natively_but_only_shown_handles_can_be_opened():
    host = Host(*(f"record {w}" for w in range(1, 23)))

    def decide(system, content):
        ctx = state(system, content)
        if ctx["step"] == 1:
            return '{"op":"search","query":"record"}'
        assert [r["id"] for r in ctx["directory"]] == [f"w{w}" for w in range(1, 9)]
        return '{"op":"open","ids":["w9"]}'

    result = read(host, decide, initial=seed())
    assert [kw["start"] for op, kw in host.log
            if op == "locate" and kw["query"] == "record"] == [0, 17]
    trace = result["trace"]
    assert trace["stop_reason"] == "invalid_action" and trace["actions"] == 1
    assert trace["decisions"]["w9"] == "index_only" and 9 not in trace["opened_ws"]
    assert result["witnesses"] == list(range(1,9)) and "record 9" not in result["text"]


def test_chunked_search_obeys_native_call_ceiling():
    class ShortReads(Host):
        def row(self, w, op, offset=0, length=4096):
            return super().row(w, op, offset, min(length, 2048))

    host = ShortReads(*("x" * 50000 for _ in range(8)))
    with pytest.raises(EvidenceChanged, match="call"):
        read(host, script({"op": "search", "query": "x"}), initial=seed())
    assert len(host.log) <= 128


def test_search_rejects_index_open_identity_drift():
    host = Host("launch")

    def drift(op, frame):
        if op == "open":
            frame["evidence"][0]["revision"] = 2

    host.mutate = drift
    with pytest.raises(EvidenceChanged):
        read(host, script({"op": "search", "query": "launch"}), initial=seed())


def test_table_preview_uses_one_row_for_matching_terms():
    rows = ["North\tcoffee dark 10g\t12", "North\tcoffee light 20g\t18"] * 25
    rows.insert(29, "North\tcoffee dark 20g\t37")
    part = preview("\n".join(rows), "North coffee dark 20g", 96)
    assert "North\tcoffee dark 20g\t37" in part
    assert len(part.encode()) <= 96


def test_two_search_allowances_and_query_only_center():
    text = "distractor background redundant " + "a " * 720 + "violet " + "b " * 380
    host = Host(*(text + str(i) for i in range(12)))

    def decide(system, content):
        ctx = state(system, content)
        if ctx["step"] == 1:
            return '{"op":"search","query":"violet"}'
        assert len(ctx["evidence"]) == 7
        for rank, v in enumerate(ctx["evidence"]):
            assert "violet" in v["text"]
            assert v["text"] == host.rows[rank+1]
        return '{"op":"search","query":"second"}'

    out = read(host, decide, "distractor background redundant", initial=seed())
    assert out["trace"]["decisions"]["w1"] == "search_lead"
    assert out["trace"]["decisions"]["w9"] == "search_lead"
    assert out["trace"]["text_bytes"] > 8192
    assert "violet" in preview(text, "absent", 512, fallback="violet")


def test_single_search_delivers_over_eight_but_at_most_sixteen_kib():
    body = "launch " + "a" * 9993

    def decide(system, content):
        ctx = state(system, content)
        if ctx["step"] == 1:
            return '{"op":"search","query":"launch"}'
        assert [r["text"] for r in ctx["evidence"]] == [body]
        return Direct("done")

    result = read(Host(body, "launch " + "b" * 7000), decide, initial=seed())
    assert body in result["text"] and "bbb" not in result["text"]
