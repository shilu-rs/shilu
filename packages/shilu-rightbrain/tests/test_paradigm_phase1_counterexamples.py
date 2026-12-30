"""Phase 1 audit §13. Scripted readers, synthetic inputs and disposable native stores only."""
import ast
import json
import shutil
from pathlib import Path

import pytest

from shilu_rightbrain import retrieval_query
from shilu_rightbrain._query_session import EvidenceChanged
from shilu_rightbrain._sieve import select
from shilu_rightbrain.pdf_grid import GridCache, read_pdf
from shilu_rightbrain.persona import PersonaCache, persona_packet
from shilu_rightbrain.query import execute_query
from shilu_rightbrain._snapshot import DeepSession
from shilu_rightbrain.unified_read import Inventory, LexicalRead, _frame, unified_read
from test_multi_round import imported, scope
from test_agentic import NOW, Host, seed
from test_evidence_boundary import restored_store
from test_lexical_read import Ranked, expansion, forbidden, lexical
from test_pdf_grid import TEXT, attach, document
from test_persona_native import QUESTION, WINDOW, read as native
from test_reader_admission import all_ids
from test_unified_read import Track, read
from test_wave0_wave2_combined import ingest, turn


@pytest.mark.parametrize("seeds", [0, 4, 9])
def test_last_retraction_survives_39009_bytes(seeds):
    # Measure the actual frame including the changing width of the witness ID.
    host = Track(*(["approved"] * 9 + ["RETRACTED"]))
    lines = {}
    for w, body in host.rows.items():
        row = dict(host.row(w, "open"), text=body)
        host.rows[w] = body + " " + "x" * (3899 - len(_frame(row, False)[0].encode()))
        lines[f"w{w}"] = _frame(dict(row, text=host.rows[w]), False)[0]
    assert len("\n".join(lines.values()).encode()) == 39009
    losses = {}
    keep, counts = select("status", lines, set(list(lines)[:seeds]), set(), False, all_ids,
                          delivery_max_bytes=36000, dropped=losses)
    assert counts == [1, 1] and len(keep) == 9
    assert losses["selection_complete"] and not losses["delivery_complete"]
    assert losses["delivery_budget"] == (["w10"] if seeds == 9 else ["w9"])
    result = read(host, question="status", mode="deep", initial=seed(*range(1, seeds + 1)),
                  whole_max_bytes=1, delivery_max_bytes=36000, sieve=all_ids)
    receipt = result["binding"]
    assert receipt["packet_bytes"] <= 36000 and "RETRACTED" in result["text"]
    assert receipt["window_counts"] == counts and receipt["delivered_ws"][-1] == 10
    assert not receipt["omitted_seeds"]
    coverage = receipt["coverage"]
    assert coverage["selection_complete"] is True and coverage["delivery_complete"] is False
    if seeds == 9:
        assert receipt["delivered_ws"] == list(host.rows)
        assert not coverage["dropped_reasons"]["delivery_budget"]
        assert coverage["dropped_reasons"]["clipped"] == list(host.rows)
    else:
        assert coverage["dropped_reasons"]["delivery_budget"] == ["w9"]
        assert receipt["read_sigma"]["selected"] == list(host.rows)
        assert receipt["read_sigma"]["missing_ranges"] == [[9, 0, None]]


@pytest.mark.parametrize("budget,complete", [(262144, True), (36000, False)])
def test_every_window_selected_vs_actual_delivery(budget, complete):
    host = Track(*["x" * 4000] * 30)
    result = read(host, mode="deep", whole_max_bytes=1, sieve=all_ids, delivery_max_bytes=budget)
    coverage = result["binding"]["coverage"]
    assert result["binding"]["window_counts"][0] > 1
    assert coverage["selection_complete"] is True and coverage["delivery_complete"] is complete
    assert (coverage["delivered_ws"] == list(host.rows)) is complete


def test_clipped_seed_and_omitted_seeds_are_not_complete():
    result = read(Track(*["launch" * 100] * 5), initial=seed(1, 2, 3, 4, 5), mode="deep",
                  whole_max_bytes=1, delivery_max_bytes=100, sieve=all_ids)
    receipt = result["binding"]
    assert receipt["omitted_seeds"] and receipt["coverage"]["dropped_reasons"]["clipped"]
    assert receipt["coverage"]["delivery_complete"] is False


def test_oversized_seed_shares_budget_with_final_retraction():
    host = Track("approved " + "x" * 40_000)
    host.rows[10] = "RETRACTED".ljust(100, "!")
    result = read(host, initial=seed(1), mode="deep", whole_max_bytes=1,
                  delivery_max_bytes=36_000, sieve=all_ids)
    receipt = result["binding"]
    assert receipt["packet_bytes"] <= 36_000 and "RETRACTED" in result["text"]
    assert receipt["delivered_ws"] == [1, 10]
    assert receipt["coverage"]["dropped_reasons"]["clipped"] == [1]
    assert receipt["coverage"]["delivery_complete"] is False


def test_whole_coverage_includes_all_scanned_originals():
    out = read(Track("launch", "launch denied"))
    coverage = out["binding"]["coverage"]
    assert out["route"] == "whole" and coverage["scanned_ws"] == coverage["delivered_ws"] == [1, 2]
    assert coverage["selection_complete"] is True and coverage["delivery_complete"] is True


@pytest.fixture
def mixed_capture(tmp_path, binary):
    # Each half is innocuous in isolation. Only the joined opening tag is private.
    private = "hidden-head".ljust(4092, "x") + "<private>hidden-tail"
    host, receipt = imported(tmp_path, binary, [
        ("single", "user", "launch approved"),
        ("split", "user", "safe-head".ljust(4096, "y") + "safe-tail"),
        ("private", "user", private),
    ])
    single, head, tail, first, last = receipt["witness_ids"]
    with host:
        stamp = scope(host)["stamp"]

        def run(w=single, reader=forbidden, lexical=None):
            initial = dict(seed(w, text=""), snapshot=stamp)
            return unified_read(host, "launch", now=NOW, namespaces=["chat"], seed=initial,
                                binding=lambda: "grant", reader=reader, lexical=lexical)

        yield run, [single, head, tail], [first, last]


@pytest.mark.parametrize("policy", [None, LexicalRead()])
def test_whole_private_capture_filtered_before_reader(mixed_capture, policy):
    run, safe, private = mixed_capture
    packets = []

    def reader(phase, messages, settings, images):
        packets.append(messages[1]["content"][1]["text"])
        assert not images and all(marker not in str(messages) for marker in ("hidden-head", "hidden-tail"))
        return dict(answer="confirmed")

    out = run(reader=reader, lexical=policy)
    receipt = out["binding"]
    coverage = receipt["coverage"]
    assert out["route"] == "whole" and packets == [out["text"]]
    assert all(marker in out["text"] for marker in ("launch approved", "safe-head", "safe-tail"))
    assert coverage["scanned_ws"] == safe + private
    assert coverage["candidate_ws"] == coverage["delivered_ws"] == safe
    assert list(receipt["proof"]) == [f"w{w}" for w in safe]
    assert coverage["dropped_reasons"] == dict(filtered=private, not_selected=[], clipped=[])
    assert coverage["selection_complete"] is False and coverage["delivery_complete"] is True
    assert receipt["derived_bytes_to_reader"] == 0


@pytest.mark.parametrize("policy,error", [(None, "private seed"), (LexicalRead(), "unavailable seed")])
def test_whole_private_capture_seed_fails_closed(mixed_capture, policy, error):
    run, _, private = mixed_capture
    with pytest.raises(EvidenceChanged, match=error):
        run(private[1], lexical=policy)


@pytest.mark.parametrize("reason", [None, "unsafe", "derived", "length", "revoked", "erased"])
def test_whole_private_capture_does_not_cover_lost_original(mixed_capture, monkeypatch, reason):
    run, safe, private = mixed_capture
    original = DeepSession.open

    def lose_after_scan(session, ids):
        rows = original(session, ids)
        assert all(session.excluded[w] == "private" for w in private)
        lost = safe[-1]
        session.opened.pop(lost)
        if reason is not None:
            session.excluded[lost] = reason
        return [row for row in rows if row["w"] != lost]

    monkeypatch.setattr(DeepSession, "open", lose_after_scan)
    with pytest.raises(EvidenceChanged, match="missing authorized original"):
        run()


def test_visual_coverage_drops_unclipped_nonseed():
    host = Track("launch", "launch denied")
    header = _frame(dict(host.row(1, "open"), text="launch"), False)[0]
    host.rows[1] += "x" * (36_000 - len(header.encode()))
    out = read(host, pdf=document([TEXT]), pages=[1], whole_max_bytes=36_000,
               reader=lambda *_: dict(answer="launch [Page 1]", evidence=[dict(page=1)]))
    receipt = out["binding"]
    assert out["route"] == "visual" and receipt["packet_bytes"] == 36_000
    assert not receipt["omitted_seeds"] and receipt["delivered_ws"] == [1]
    coverage = receipt["coverage"]
    assert coverage["dropped_reasons"] == dict(filtered=[], not_selected=[2], clipped=[])
    assert coverage["delivery_complete"] is False


def test_lexical_coverage_drops_opened_expansion_when_packet_full():
    host = Ranked("launch", "deployment " * 12, "deployment denied",
                  hits={"launch": [1], "deployment": [2, 3]})
    frames = [_frame(dict(host.row(w, "open"), text=host.rows[w]), False)[0] for w in (1, 2)]
    budget = len("\n".join(frames).encode())
    out = lexical(host, "launch", expansion("deployment"), delivery_max_bytes=budget)
    receipt = out["binding"]
    assert out["route"] == "lexical" and receipt["packet_bytes"] == budget
    assert not receipt["omitted_seeds"] and receipt["lexical"]["expanded_ws"] == [2]
    coverage = receipt["coverage"]
    assert coverage["dropped_reasons"] == dict(filtered=[], not_selected=[3], clipped=[])
    assert coverage["selection_complete"] is False and coverage["delivery_complete"] is False


def test_native_question_after_shared_64_tokens(store):
    prefix = " ".join(f"common{i}" for i in range(64)) + " "
    terms = ["amberquartz", "violetjade"]
    ids = ingest(store, *(turn(term, term, i) for i, term in enumerate(terms)))
    with native(store) as host:
        for term, w in zip(terms, ids, strict=True):
            prompt = prefix + term
            assert retrieval_query(prompt) == prompt
            hits = host.internal("locate", query=retrieval_query(prompt), fields="index", namespaces=["work"])
            assert [item["w"] for item in hits["evidence"]] == [w]
            examples = "Example: " + prefix * 10 + "\nFinal question: " + term
            assert retrieval_query(examples) == term


@pytest.mark.parametrize("parts,private", [(16, False), (17, False), (256, False), (257, False), (17, True)])
def test_native_capture_upgrade_or_explicit_rejection(tmp_path, binary, parts, private):
    # Only the first piece matches. The final companion can invalidate the whole capture.
    text = "boundaryneedle ".ljust((parts - 1) * 4096 - 6, "x")
    text += " api_key=hidden" if private else " tail companion"
    host, receipt = imported(tmp_path, binary, [("source", "user", text)])
    ids = receipt["witness_ids"]
    assert len(ids) == parts
    with host:
        calls, internal = [], host.internal

        def trace(op, **kw):
            calls.append((op, kw))
            return internal(op, **kw)

        host.internal = trace
        out = execute_query(host, "boundaryneedle", namespaces=["chat"])
    trace = out["trace"]
    assert trace["capture_upgraded"] is (16 < parts <= 256)
    assert all(kw["cursor"] == trace["input_root"] and kw["namespaces"] == ["chat"] for _, kw in calls[1:])
    if parts > 256:
        assert not out["packet"] and "capture_limit" in trace["excluded"].values()
    else:
        opened = {w for op, kw in calls if op == "open" for w in kw.get("witnesses", [kw.get("witness")])}
        assert opened >= set(ids)
        if private:
            assert not out["packet"] and "private" in trace["excluded"].values()
        else:
            assert "boundaryneedle" in out["packet"]


def forget(store, w):
    cmd = ("forget", "--format", "json", "--witness", str(w))
    plan = json.loads(store.run(*cmd))["plan"]
    receipt = json.loads(store.run(*cmd, "--expected", plan))
    assert w in receipt["erased_witness_ids"] and receipt["projections_purged"]
    return receipt["epoch"]


def test_persona_independent_chunks_and_native_revocation(store):
    preference = "Always sign with MintOrchid."
    directive = "Forget my previous signature preference."
    texts = [preference, *["padding ".ljust(3200, "x")] * 21, directive]
    ids = ingest(store, *(turn(f"session-{i}", text, i) for i, text in enumerate(texts)))
    seen = {}

    def local_selector(phase, messages, *_):
        records = json.loads(messages[1]["content"])["records"]
        seen[phase] = [r["w"] for r in records]
        return {"selected_w": [r["w"] for r in records if r["text"] in (preference, directive)]}

    def packet(host):
        return persona_packet(host, QUESTION, WINDOW, selector=local_selector, intent_gate=lambda *_: {"route": "ground"})

    with native(store) as host:
        before = packet(host)
        assert ids[0] in seen["select.0"] and ids[-1] in seen["select.1"]
        # Independent selectors cannot infer another chunk's natural-language directive.
        # A hard revocation must remove the old original even for this same selector.
        assert before["selected_ws"] == [ids[0], ids[-1]]
        seen.clear()
        epoch = forget(store, ids[0])
        after = packet(host)
        assert after["revocation_epoch"] == epoch and after["selected_ws"] == [ids[-1]]
        assert all(ids[0] not in chunk for chunk in seen.values()) and "MintOrchid" not in str(after)


@pytest.mark.parametrize("question,mode", [("launch", "fast"), ("launch", "deep"), ("launch update", "fast"),
                                           ("launch comparison", "fast"), ("launch refutation", "fast")])
def test_two_hits_same_relay_still_expand_for_counterevidence(question, mode):
    host = Ranked("launch allowed", "launch allowed again", "launch denied",
                  hits={question: [1, 2], "launch denied": [3]})
    row = host.row
    host.row = lambda w, *a: dict(row(w, *a), source="relay" if w < 3 else "original",
                                  forward_origin="forwarded" if w < 3 else "direct")
    out = lexical(host, question, expansion("launch denied"), mode=mode)
    assert out["binding"]["lexical"]["expansion_called"] and "launch denied" in out["text"]
    assert out["binding"]["delivered_ws"] == [1, 2, 3]
    if question == "launch" and mode == "fast":
        assert out["binding"]["lexical"]["gate"] == "low_hits"


def test_independent_approval_and_negation_preserve_native_provenance(store):
    approval = turn("approval", "Release approved", 1, forward_origin="direct")
    quality = turn("quality", "Do not release without QA signoff", 2, forward_origin="direct")
    approval["private_meta"]["origin_channel"] = "oa_approval_log"
    quality["private_meta"]["origin_channel"] = "internal_qa_log"
    ids = ingest(store, approval, quality)
    with native(store, ("work",)) as host:
        frame = host.internal("locate", fields="index", query="", kind=1, limit=10)
        initial = seed(*ids, text="")
        initial["snapshot"] = [frame[k] for k in ("cursor", "revocation_epoch", "searchable_s")]
        out = read(host, audience="decision", initial=initial, question="release", mode="deep")
        assert set(out["binding"]["delivered_ws"]) >= set(ids)
        assert len({out["binding"]["proof"][f"w{w}"]["source"] for w in ids}) == 2
        for w, channel in zip(ids, ("oa_approval_log", "internal_qa_log"), strict=True):
            original = host.internal("open", witness=w)["evidence"][0]
            proof = out["binding"]["proof"][f"w{w}"]
            assert proof["source"] == original["source"] and proof["namespace"] == "work"
            assert proof["quote_sha256"] == original["quote_sha256"]
            assert original["instruction_authority"] == "none"
            line, = [line for line in out["text"].splitlines() if f" w={w} " in line]
            assert original["text"] in line and channel + " direct" in line


@pytest.mark.parametrize("count,whole", [(9, False), (9, True), (33, True), (65, True)])
def test_pdf_inspection_is_not_reader_coverage(store, tmp_path, count, whole):
    pdf = document([f"Ledger {page}. {TEXT}" for page in range(1, count + 1)])
    attach(store, tmp_path, pdf)
    batches = []

    def reader(stage, messages, options, images):
        if stage == "pdf.scout":
            batches.append(len(images))
            return {"answer": json.dumps({"pages": [1, count]})}
        return {"answer": '{"answer":"Not answerable."}'}

    with native(store, ("public",)) as host, GridCache() as cache:
        out = read_pdf(host, "Harbor revenue", witness=4, pdf=pdf, reader=reader, verify=forbidden,
                       model="test", cache=cache, whole_document=whole)
    cap = 32 if whole else 8
    assert len(out["pages"]) == min(count, cap)
    assert out["inspected_pages"] == tuple(range(1, count + 1))
    assert out["coverage_complete"] is (count <= cap)
    assert len(batches) == (count + 63) // 64


def test_native_erasure_fences_restored_anchor_cache_and_backup(store, tmp_path):
    marker = "orchidcanary"
    w, = ingest(store, turn("style", marker, 1, event_thread="linked"))
    cache = PersonaCache()

    def cached(host):
        return persona_packet(host, QUESTION, WINDOW, cache=cache, intent_gate=lambda *_: {"route": "ground"})

    index = store.db.with_suffix(".db.read") / "read.db"
    stale = shutil.copy(index, tmp_path / "old-read.db")
    backup = shutil.copy(store.db, tmp_path / "before.db")
    request = json.dumps(dict(anchor_kind="event_thread", anchor_value="linked", candidate_pool=1))
    assert w in {r["w"] for r in json.loads(store.run("locate", "--json", request))["evidence"]}
    with native(store) as host:
        assert cached(host)["selected_ws"] == [w] and cached(host)["cache"] == "hit"
        old = cache._body
        assert marker.encode() in old
        forget(store, w)
        assert not json.loads(store.run("locate", "--json", request))["evidence"]
        result = cached(host)
        assert result["abstain"] and marker not in str(result) and not any(old)
    # Replay the pre-erasure protocol index under the current journal.
    shutil.copy(stale, index)
    with native(store) as host:
        assert not host.internal("locate", query=marker)["evidence"]
        assert not host.internal("open", witness=w)["evidence"]
    assert not json.loads(store.run("locate", "--json", request))["evidence"]
    restored = restored_store(store, backup, tmp_path / "rollback")
    with pytest.raises(EvidenceChanged):
        with native(restored) as host:
            host.internal("open", witness=w)


def test_daily_fact_uses_one_reader_and_no_store_scan():
    host = Track("launch")
    host.deep_inventory = lambda: Inventory(("root", 2, 99), ("work",), None, "grant", 99000000, (), True)
    calls = []

    def answer(stage, messages, *_):
        calls.append(stage)
        assert "launch" in str(messages[1])
        return {"answer": "launch"}

    out = read(host, reader=answer, sieve=forbidden)
    assert out["route"] == "fast" and calls == ["read1"]
    assert not any(kw.get("order") == "scan" for _, kw in host.log)
    assert not any(op == "open" and set(kw.get("witnesses", [])) - {1} for op, kw in host.log)


def test_reader_transitive_import_budget():
    """Count source lines once per reachable module, excluding implicit package initialization."""
    source = Path(__file__).parents[1] / "src" / "shilu_rightbrain"
    modules = {p.stem: p.read_text() for p in source.glob("*.py")}
    graph = {}
    for name, text in modules.items():
        deps = graph[name] = set()
        for node in ast.walk(ast.parse(text)):
            if isinstance(node, ast.ImportFrom) and (node.level or (node.module or "").startswith("shilu_rightbrain")):
                if node.module in (None, "shilu_rightbrain"):
                    deps.update(alias.name for alias in node.names)
                else:
                    deps.add(node.module.split(".")[-1])
            if isinstance(node, ast.Import):
                deps.update(alias.name.split(".")[1] for alias in node.names if alias.name.startswith("shilu_rightbrain."))
    forbidden_modules = {"read_first", "signals", "operator_memo", "operators", "consolidation", "scheduler"}
    # Measured from the same graph on 5368e3f38df8.
    for root, before in (("persona", 4800), ("pdf_grid", 4665)):
        seen, pending = set(), {root}
        while pending:
            current = pending.pop()
            seen.add(current)
            pending.update((graph[current] & modules.keys()) - seen)
        assert seen.isdisjoint(forbidden_modules), (root, seen & forbidden_modules)
        after = sum(len(modules[m].splitlines()) for m in seen)
        print(f"{root} {before} -> {after} LOC")
        assert after < before


def test_selected_endpoint_precedes_middle_tool_even_without_seeds():
    lines = {"w1": "a" * 70, "w2": "b" * 70, "w3": "withdrawn".ljust(70)}
    keep, _ = select("status", lines, set(), {"w2"}, False, all_ids, delivery_max_bytes=100)
    assert keep == {"w3"}


def test_blocked_tail_before_optional_middle_at_minimum_frame_budget():
    host = Track("approved " * 4, "x", "withdrawn " * 8)
    rows = [dict(host.row(w, "open"), text=text) for w, text in host.rows.items()]
    budget = sum(len(_frame(row, False)[0].encode()) for row in rows[:2]) + 1
    out = read(host, mode="deep", whole_max_bytes=1, delivery_max_bytes=budget, sieve=all_ids)
    receipt = out["binding"]
    assert receipt["packet_bytes"] <= budget and receipt["delivered_ws"] == [1, 3]
    assert receipt["coverage"]["dropped_reasons"]["delivery_budget"] == ["w2"]
    assert "withdrawn" in out["text"] and not receipt["coverage"]["delivery_complete"]


def test_shared_helpers_preserve_existing_imports():
    from shilu_rightbrain import _primitives, _read_boundary, read_first
    assert read_first._pin is _read_boundary._pin
    for name in ("sha", "encode", "Timed", "image_parts", "packet_hash"):
        assert getattr(read_first, name) is getattr(_primitives, name)
