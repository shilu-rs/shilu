"""Long requests and full coverage on isolated synthetic stores and scripted transports."""
import ast
import json
import re
from hashlib import sha256
from pathlib import Path

import pytest
from shilu_rightbrain import is_whole_summary_query, multi_round_read, retrieval_query
from shilu_rightbrain import pdf_grid as grid
from shilu_rightbrain.persona import CURATED_USER_BYTES, MAX_USER_BYTES
from shilu_rightbrain.query import EvidenceChanged, execute_query
from shilu_rightbrain.unified_read import LexicalRead, STANDARD, estimate_tokens
from test_agentic import Native, seed
from test_lexical_read import Ranked, expansion, forbidden
from test_multi_round import imported, scope, unpack
from test_pdf_grid import TEXT, attach, document, NativeReader
from test_unified_read import Track, read


def all_ids(phase, messages, *_):
    return dict(answer=json.dumps({"ids": re.findall(r"^\[(w\d+)\]", messages[1]["content"], re.M)}))


def test_summary_uses_verbatim_reader_task_but_no_prompt_search():
    question = ("Example\nQuestion: Summarize this book.\nAnswer: " + "fiction " * 1060 + "\n") * 2
    task = "Write a summary of the entire novel."
    question += "Final question: " + task
    assert 17_000 < len(question.encode()) < 17_200 and retrieval_query(question) == task
    assert is_whole_summary_query(question) and is_whole_summary_query("请总结全书")
    assert not is_whole_summary_query("Who corrected the invoice?")
    host = Track(*(["book " * 1000] * 100))
    with pytest.raises(ValueError):
        execute_query(host, question)
    assert not host.log
    def reader(_, messages, *__):
        assert messages[1]["content"][0]["text"] == question + "\n\n"
        return {"answer": "ok"}
    out = read(host, question=question, reader=reader, lexical=LexicalRead(expand=forbidden), sieve=forbidden)
    assert out["route"] == "whole" and len(out["binding"]["delivered_ws"]) == 100
    assert all(not args.get("query") for _, args in host.log)


@pytest.mark.parametrize("marker", ["Question", "Q", "Query", "问题", "Task"])
def test_few_shot_final_choices_and_unicode_bound(marker):
    real = "Which revision?\nA. 一\nB. 二\nC. 三\nD. 最终选项"
    question = (marker + ": " + "word " * 200 + "\nAnswer: first\n") * 5 + marker + ": " + real
    assert retrieval_query(question) == real
    for cap in (1, 2, 3, 29, 256, 4096):
        term = retrieval_query("head" + "你" * 3000 + "suffix", max_bytes=cap)
        assert len(term.encode()) <= cap and "�" not in term
        if cap > 20: assert term.startswith("head") and term.endswith("suffix")
    host = Ranked("answer", hits={real: [1]})
    got = []
    read(host, question=question, lexical=LexicalRead(), reader=lambda _, m, *_a: got.append(m) or dict(answer="ok"))
    assert host.log[0][1]["query"] == real and got[0][1]["content"][0]["text"].strip() == question


def test_fast_large_prompt_has_independent_native_query():
    question = "example " * 900 + "What is the launch date?"
    got = []
    out = read(Track("launch"), whole_max_bytes=1, question=question, search_query="launch",
               reader=lambda _, m, *_a: got.append(m) or dict(answer="confirmed"))
    assert out["route"] == "fast" and got[0][1]["content"][0]["text"] == question


def test_direct_token_admission_and_no_450001_cliff():
    assert estimate_tokens("abcd") == 1 and estimate_tokens("中文") == 3 and estimate_tokens("ab中") == 2
    for row, route in (("a" * 6000, "whole"), ("你" * 2000, "sieve")):
        host = Track("a", *([row] * 75))
        out = read(host, mode="deep", max_input_tokens=150_000)
        assert out["route"] == route
        coverage = out["binding"]["coverage"]
        assert coverage["total_store_bytes"] == 450001
        assert coverage["estimated_tokens"] == estimate_tokens(out["text"]) < 150_000
    large = read(Track(*(["z" * 6000] * 295)), whole_max_bytes=1_800_000, mode="deep", sieve=forbidden)
    assert large["route"] == "whole" and large["text"].count("z") >= 1_770_000


def test_sieve_sees_unclipped_seed_before_focused_reopen():
    original = "begin " + "x " * 23000 + "violetneedle"
    seen = []
    def select(phase, messages, *_):
        seen.append(messages[1]["content"])
        return dict(answer='{"ids":["w1"]}')
    out = read(Track(original), question="violetneedle", mode="deep", whole_max_bytes=1, delivery_max_bytes=400, sieve=select)
    assert original in seen[0] and out["text"].endswith('violetneedle"')
    assert out["binding"]["packet_bytes"] <= 400
    assert out["binding"]["coverage"]["dropped_reasons"]["clipped"] == [1]
    span, = out["binding"]["proof"]["w1"]["visible_ranges"]
    assert span["offset"] > 0
    assert sha256(original.encode()[span["offset"]:]).hexdigest() == span["range_sha256"]


@pytest.mark.parametrize("budget", [None, 450_000])
def test_above_two_mb_full_coverage_and_selection_budget(budget):
    host = Track(*(["ch " * 2000] * 334), "last evidence")
    out = read(host, mode="deep", sieve=all_ids, delivery_max_bytes=budget, search_query="evidence")
    receipt = out["binding"]
    assert out["route"] == "neighborhood"
    assert {a["start"] for _, a in host.log if a.get("order") == "scan"} == set(range(0, 335, 64))
    assert {a["query"] for _, a in host.log if a.get("fields") == "outline"} == {"evidence"}
    coverage = receipt["coverage"]
    assert coverage["scanned_ws"] == coverage["candidate_ws"] == list(host.rows)
    assert coverage["delivered_ws"] == receipt["delivered_ws"] and "last evidence" in out["text"]
    assert set(coverage["dropped_reasons"]["not_selected"]) == set(host.rows) - set(receipt["delivered_ws"])
    cap = budget or 262_144
    assert cap - 6100 <= receipt["packet_bytes"] <= cap


def test_lexical_whole_preserves_history_and_expansion_supplements_high_hits():
    out = read(Track("launch", "notes " * 5000), lexical=LexicalRead(forbidden))
    assert out["route"] == "whole" and out["binding"]["packet_bytes"] > 16_000
    policy = LexicalRead(expansion("launch deployment"))
    for task in ("all", "list", "every", "compare", "how many", "before", "after", "changed", "所有", "哪些", "多少", "变化", "之前", "之后"):
        assert policy.gate(task, 8, False) == "deep"
    host = Ranked("launch", "launch", "launch deployment", hits={"list all launch": [2, 1], "launch deployment": [3]})
    out = read(host, question="list all launch", lexical=policy)
    assert out["binding"]["delivered_ws"] == [2, 1, 3]


def test_four_native_hops_with_refutation_and_large_budget(binary, tmp_path):
    host, _ = imported(tmp_path, binary, [("source", "user", w) for w in ("seed", "bridge", "refutation", "correction", "last")])
    steps = iter([{"query": "bridge"}, {"counter_query": "refutation"}, {"selected_w": [4]}, {"query": "last"}])
    deltas = []
    def ask(delta):
        deltas.append([r["w"] for r in unpack(delta)])
        return next(steps)
    with host:
        opts = scope(host)
        out = multi_round_read(host, [1], task="multi_hop", follow_up=ask, max_rounds=4, max_bytes=450_000, **opts)
        for task in ("persona", "personamem"):
            with pytest.raises(ValueError): multi_round_read(host, [1], task=task, follow_up=forbidden, **opts)
    assert deltas == [[1], [2], [3], [4]]
    assert out["selected_ws"] == [1, 2, 3, 4, 5] and out["rounds"] == 4
    assert out["counter_searches"] == 1 and out["derived_bytes_to_reader"] == 0


def test_native_large_capture_upgrades_same_pin_and_grants(store):
    text = "x" * 76712 + " needle"
    store.run("clip", text, "--namespace", "work", "--source", "long")
    host = Native(store)
    out = execute_query(host, "needle", namespaces=["work"])
    assert "needle" in out["packet"] and out["trace"]["capture_upgraded"]
    assert {w for op, kw in host.log if op == "open" for w in kw.get("witnesses", [])} >= set(range(4, 23))
    assert all(kw["namespaces"] == ["work"] and kw["cursor"] == out["trace"]["input_root"] for _, kw in host.log[1:])


@pytest.mark.parametrize("failure", ["checksum", "erasure", "revoked", "privacy", "over_limit", "ok"])
def test_capture_upgrade_authenticates_every_companion(failure):
    count = 257 if failure == "over_limit" else 65
    host = Ranked("answer", *(["safe"] * (count - 1)), hits={"answer": [1]})
    if failure == "privacy": host.rows.update({64: " api_ke", 65: "y=hidden"})
    original = host.row
    def row(w, op, *args):
        part = dict(original(w, op, *args), capture=f"1:{count}")
        if w == 65 and failure == "checksum": part["range_sha256"] = "0" * 64
        if w == 65 and failure == "erasure": part["erased"] = True
        if w == 65 and failure == "revoked": host.epoch += 1
        return part
    host.row = row
    if failure in ("checksum", "revoked", "erasure"):
        with pytest.raises(EvidenceChanged): execute_query(host, "answer", namespaces=["work"])
        return
    out = execute_query(host, "answer", namespaces=["work"])
    assert bool(out["packet"]) == (failure == "ok")
    assert out["trace"]["capture_upgraded"] == (count <= 256)
    if count > 256: assert "capture_limit" in out["trace"]["excluded"].values()


def test_pdf_auto_paginates_all_physical_pages(store, tmp_path):
    assert grid.is_whole_document_query("List all tables", 70)
    assert grid.is_whole_document_query("全文共有多少幅插图？", 70)
    assert not grid.is_whole_document_query("How many columns on page 7?", 70)
    pdf = document([TEXT] * 70)
    attach(store, tmp_path, pdf)
    calls = []
    def reader(stage, messages, _, images):
        calls.append((stage, len(images)))
        if stage == "pdf.scout":
            return dict(answer=json.dumps({"pages": [1, 70]}))
        return dict(answer='{"answer":"Not answerable."}')
    with NativeReader(store.binary, store.db, store.trust, ["public"]) as host, grid.GridCache() as cache:
        opts = dict(witness=4, pdf=pdf, reader=reader, verify=forbidden, cache=cache, model="test")
        for invalid in (1, None, "yes"):
            with pytest.raises(ValueError): grid.read_pdf(host, "Count all charts", whole_document=invalid, **opts)
        out = grid.read_pdf(host, "Count all charts", whole_document="auto", **opts)
    assert calls == [("pdf.scout", 4), ("pdf.scout", 1), ("pdf.reader", 32)]
    assert out["pages"][:2] == (1, 70) and out["inspected_pages"] == tuple(range(1, 71)) and not out["coverage_complete"]


@pytest.mark.parametrize("last", [grid.Verdict.SUPPORTED, grid.Verdict.CONFLICT, grid.Verdict.UNSUPPORTED])
def test_all_precision_batches_required(last, monkeypatch):
    from io import BytesIO
    from PIL import Image
    buf = BytesIO()
    im = Image.new("RGB", (1600, 1200), "white")
    im.putpixel((0, 0), (0, 0, 0))
    im.save(buf, format="PNG")
    png = buf.getvalue()
    def render(_, p, box, dpi, receipt):
        assert dpi == 300
        receipt.update(width=1600, height=1200, dpi=dpi)
        return png
    monkeypatch.setattr(grid, "render_region", render)
    pages = dict.fromkeys(range(1, 22), png)
    answer = "Evidence " + " ".join(f"[Page {p}]" for p in pages)
    rows = [dict(page=p, box=[0, 0, 1000, 1000], observation="visible") for p in pages]
    calls = []
    def check(_, claim, originals, evidence):
        assert claim == answer and dict(originals) == pages
        assert len(evidence) * 1_920_000 <= 32_000_000
        calls.extend(o.page for o in evidence)
        return last if len(calls) == len(pages) else grid.Verdict.SUPPORTED
    with grid.GridCache() as cache:
        run = grid._Run(None, 1, cache, "q", None)
        run.live, run.pin, run.stamp = (lambda *a: None), ("s", 0), ("c", 1, ("w",), "h")
        cache.reconcile(run.pin)
        result = grid._release(dict(answer=answer, conflict=False, evidence=rows), len(pages), pages, "q",
                               grid.evidence_verifier(check, require_crops=True),
                               precision=lambda obs: run.crops(b"%PDF-", "d", obs, True))
    assert calls == list(pages)
    assert result == (answer if last is grid.Verdict.SUPPORTED else grid.REFUSAL)


def test_protected_reader_contracts():
    assert (CURATED_USER_BYTES, MAX_USER_BYTES) == (6144, 36_000)
    assert sha256(STANDARD.encode()).hexdigest() == "452f9682a500602ee169e7da3be16532b735eea611f2f93677c47a998ba80cc4"
    src = Path(__file__).parents[1] / "src"
    assert not [f for f in src.rglob("*.py") if any(isinstance(n, ast.Assert) for n in ast.walk(ast.parse(f.read_text())))]


def test_summary_over_context_balances_chapters_without_any_fts_lookup():
    host = Track("opening", *(["body " * 1000] * 16), "conclusion")
    out = read(host, question="Summarize the whole book", whole_max_bytes=5000, delivery_max_bytes=18_000, sieve=None)
    assert out["route"] == "chapter" and out["binding"]["packet_bytes"] <= 18_000
    assert "opening" in out["text"] and "conclusion" in out["text"]
    assert out["binding"]["coverage"]["dropped_reasons"]["delivery_budget"]
    assert not any(kw.get("query") for _, kw in host.log)
