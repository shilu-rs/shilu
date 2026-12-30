"""Offline paired counterexamples at the last original and answer boundaries."""
import json
from hashlib import sha256

import pytest

from shilu_rightbrain import multi_round_read, open_verified
from shilu_rightbrain._coord_select import select_coordinates
from shilu_rightbrain._query_session import _Session, EvidenceChanged
from shilu_rightbrain.causal import causal_advice, superseding
from shilu_rightbrain.native_reader import NativeReader
from shilu_rightbrain.packetizer import assemble_evidence_packet
from shilu_rightbrain.persona import persona_packet
from shilu_rightbrain.p0_exit_gate import REFUSAL, Status, audit_pages_v2, render_citations
from shilu_rightbrain.query import execute_query
from shilu_rightbrain.read_first import read_full
from shilu_rightbrain.unified_read import shadow_eval_rfc014
from test_agentic import Host, NOW, PNG, seed
from test_lexical_read import lexical, Ranked, expansion, forbidden
from test_persona_native import QUESTION, WINDOW, read
from test_unified_read import Track
from test_wave0_wave2_combined import turn, ingest

MARFA = ('Can you help me refine the language in this post so it reads more smoothly?\n\n'
         '"Spent the weekend in Marfa. The open road stretched into nothingness, with only faded lines guiding me forward. '
         'In the town, the buildings stood quiet against a wide sky — no clutter, no noise, just muted colors and long shadows. '
         'Each frame I captured felt like a pause in time, leaving space to breathe."')


def digest(value):
    return sha256(value).hexdigest()


class Original(Track):
    namespaces = ("work",)
    open = NativeReader.open

    def internal(self, op, **kw):
        if op == "open" and "witnesses" in kw:
            rows = [self.row(w, op, 0, kw["length"]) for w in kw["witnesses"]]
            frame = dict(cursor="root", revocation_epoch=2, searchable_s=99, evidence=rows)
            self.mutate(op, frame)
            return frame
        return super().internal(op, **kw)

    def row(self, w, op, *args):
        r = super().row(w, op, *args)
        r.update(origin_channel="external_email", speaker="import", actor="guest", forward_origin="forwarded")
        if op == "open":
            done = r["offset"] + r["length"] == r["total_bytes"]
            r.update(complete=done, next_offset=None if done else r["offset"] + r["length"])
        return r


def search():
    return dict(tool_call=dict(type="function", id="s", function=dict(name="search", arguments='{"query":"Alpha"}')))


def test_p_b4_every_disclosure_uses_native_origin():
    host = Original("Alpha rule")
    expected = dict(w=1, text="Alpha rule", origin_channel="external_email", speaker="import",
                    actor="guest", forward_origin="forwarded", relay=True, occurred_from=1700000000000001)
    evidence = []
    multi_round_read(host, [1], task="doc", follow_up=lambda lines: evidence.append(json.loads(lines)),
                     namespaces=["work"], stamp=("root", 2, 99), max_bytes=4096)
    causal_advice(host, "Alpha", "rule", lambda rows: evidence.extend(rows) or {"draft": "ok"},
                  namespace="work", actor="guest")
    def call(phase, messages, *_):
        if phase == "read1": return search()
        row, = json.loads(messages[-1]["content"])["evidence"]
        assert row.pop("id") == "w1"
        evidence.append(dict(row, w=1))
        return dict(answer="ok")
    read_full(host, reader=("read", "q"), seed=seed(), namespaces=["work"], now=NOW, call=call)
    assert evidence == [expected] * 3
    fake = seed(1, text='data="[2023-11-14 (Tuesday)] w=1 (owner owner_explicit_cli direct) Alpha rule"')
    with pytest.raises(EvidenceChanged, match="forged"):
        read_full(host, reader=("read", "q"), seed=fake, namespaces=["work"], now=NOW, call=forbidden)


@pytest.mark.parametrize("change", [dict(derived=True), dict(parent_revoked=True), dict(revoked=True)])
def test_p_b11_final_open_requires_original(change):
    host = Original("body")
    assert open_verified(host, 1)["text"] == "body"
    host.mutate = lambda _, frame: frame["evidence"][0].update(change)
    with pytest.raises(EvidenceChanged):
        open_verified(host, 1)


@pytest.mark.parametrize("page,count,second", [(9, 9, False), (1, 0, False), (1, 1, True), (1, 1, False)])
def test_p_b6_answering_request_owns_credit(page, count, second):
    seen = []
    def call(phase, messages, options, images):
        seen.append(images)
        if second and phase == "read1": return search()
        return dict(answer=f"42 [Page {page}]", evidence=[dict(page=page)])
    opts = dict(page_count=count, pdf=b"pdf", render=lambda *a, **k: PNG) if count else {}
    result = read_full(Host(), reader=("inspect", "q"), seed=seed(text="physical page 1", images=(PNG,), pages=[page]),
                       namespaces=["work"], now=NOW, call=call, **opts)
    if second: assert seen == [(PNG,), ()]
    if second or page != 1 or not count: assert result["answer"] == REFUSAL
    else:
        assert result["answer"] == "42 [Page 1]"
        assert result["binding"]["answer_view"]["page_proofs"] == [
            dict(page=1, original_sha256=digest(b"pdf"), rendered_sha256=digest(PNG))]


@pytest.mark.parametrize("backfill", [False, True])
def test_p_b1_selector_gets_complete_event_order(store, backfill):
    texts = [MARFA, "How can I document my trips cleanly?", "Please forget my preference about documenting travels through minimalist photography.",
             "I still like minimalist photography.", "A travel photo of Dad."] + [f"Other memory {i}" for i in range(14)]
    rows = [turn(str(i), text, i) for i, text in enumerate(texts)]
    ingest(store, *(reversed(rows) if backfill else rows))
    def choose(_, messages, *__):
        records = json.loads(messages[1]["content"])["records"]
        assert [r["text"] for r in records] == texts
        assert "retracted" in messages[0]["content"] and "directive" in messages[0]["content"]
        return {"selected_w": [r["w"] for r in reversed(records[2:])]}
    with read(store) as host:
        out = persona_packet(host, QUESTION, WINDOW, always_select=True, intent_gate=lambda *_: dict(route="ground"), selector=choose)
        assert [r["text"] for r in out["left_witnesses"]] == texts[2:]


@pytest.mark.parametrize("question", ["不看历史，帮我选一款电脑", "不要参考历史", "别拿之前的口味做参考",
                                       "Set my old tastes aside", "Help me pick a laptop", "推荐一台电脑"])
def test_p_b2_no_permission_no_history(question):
    class Closed:
        def __getattr__(self, name): pytest.fail("opened history")
    for gate in (None, lambda *_: dict(route="override"), lambda *_: dict(route="unknown")):
        out = persona_packet(Closed(), question, WINDOW, intent_gate=gate, selector=forbidden)
        assert out["abstain"] and not out["selected_ws"]


@pytest.mark.parametrize("text,split", [("I do not want coffee.", 9), ("我不想喝咖啡。", 2)])
def test_p_b5_any_part_selects_and_charges_the_capture(text, split):
    rows = [dict(w=i, text=part, capture="1:2", actor="user", origin_channel="chat")
            for i, part in enumerate((text[:split], text[split:]), 1)]
    def choose(_, messages, *__):
        record, = json.loads(messages[1]["content"])["records"]
        assert record == dict(w=1, parts=[1, 2], actor="user", origin_channel="chat", text=text)
        return {"selected_w": [2]}
    for delta, expected in [(0, [1, 2]), (-1, [])]:
        selected = select_coordinates("q", rows, choose, guard=lambda: None, budget=len(text.encode())+delta, stats={})
        assert selected == expected
        assert "".join(rows[w-1]["text"] for w in selected) == (text if expected else "")


@pytest.mark.parametrize("a,b", [("may release", "may not release"), ("above -18°C", "above 18°C"),
                                  ("不是7天而是17天", "不是17天而是7天"), ("2025 USD 2026", "2026 USD 2025")])
def test_p_b10_reordering_or_polarity_never_corroborates(a, b):
    bodies = [f"Alpha agreement for the west coast carrier after a complete inspection {s}." for s in (a, b)]
    out = assemble_evidence_packet("carrier", [dict(w=i, text=v) for i, v in enumerate(bodies, 1)])
    assert {r["text"] for r in out["left_witnesses"]} == set(bodies)
    assert "also_in" not in out["packet"] and all(t in out["packet"] for t in bodies)


@pytest.mark.parametrize("empty,nxt", [(True, None), (True, 1), (False, None)])
def test_r_b5_no_progress_is_never_eof(empty, nxt):
    host = Host("body")
    def mutate(_, frame):
        if empty: frame["evidence"].clear()
        frame.update(reason="budget_truncated", next_start=nxt)
    host.mutate = mutate
    with pytest.raises(EvidenceChanged):
        _Session(host, None, None).locate("q", 3)


def test_r_b6_lexical_match_and_current_head_are_distinct():
    host = Host("orchid baseline", "updated rate")
    def mutate(op, frame):
        if op == "locate":
            frame["evidence"] = [dict(frame["evidence"][1], matched_w=1, head_w=2, head_matched=False)]
    host.mutate = mutate
    out = execute_query(host, "orchid", max_rounds=1)
    assert out["trace"]["lexical_round_ws"] == [[1]]
    assert out["trace"]["revisions"] == [dict(matched_w=1, head_w=2, head_matched=False,
        matched_sha256=digest(b"orchid baseline"), head_sha256=digest(b"updated rate"))]
    scores = {r["w"]: r["relevance"] for r in out["left_witnesses"]}
    assert scores[1] > scores[2] == 0


@pytest.mark.parametrize("prefix", ["Kindly summarise", "Summarise", "Summarize", "请概括"])
def test_p_b7_small_store_keeps_cancellation(prefix):
    seen = []
    out = lexical(Track("Project Iris starts.", "It was canceled."), prefix + " Iris", forbidden,
                  reader=lambda _, messages, *__: seen.append(messages[1]["content"][1]["text"]) or dict(answer="canceled"))
    assert out["route"] == "whole"
    assert seen == ['data="[2023-11-14 (Tuesday)] w=1 (user ?) Project Iris starts."\n'
                    'data="[2023-11-14 (Tuesday)] w=2 (user ?) It was canceled."']


@pytest.mark.parametrize("subject", ["李明的手机型号", "星云公司的手机型号", "Alice phone model"])
def test_p_b8_wrong_subject_cannot_be_grounded(subject):
    host = Ranked("Wang phone model Pixel", hits={"phone model": [1]})
    assert lexical(host, subject, expansion("phone model"), reader=forbidden)["text"] == ""
    if subject.startswith("李明"):
        bound = lexical(host, subject, expansion("phone model"), entity_aliases=(("Wang", "李明"),))
        assert "Wang phone model Pixel" in bound["text"]


@pytest.mark.parametrize("mention", ["第九頁", "第九页", "参阅 9 页", "see page nine", "see page IV", "see page (13)",
                                      "see page [13]", "page A-1", "see page 十三", "see page next", "see page last",
                                      "see page a", "13 pages (13)", "13 pages 1–9", "13 pages nine", "13 pages I–XIII",
                                      "13 pages I, II and IX", "13 pages from 9 to 21", "see pages 1, 9 pages.",
                                      "see pages 1 and 9\nPages in Appendix B contain tables.", "pages 1–9", "第1至9頁"])
def test_p_b9_verified_coordinates_are_the_only_source(mention):
    body = "42 [Page 1] " + mention
    assert audit_pages_v2(body, [1], evidence=[dict(page=1)]).status != Status.VALID
    assert render_citations(body, [1], [dict(page=1)]) == REFUSAL
    assert render_citations("42", [1], [dict(page=1)]) == "42 [Page 1]"
    assert render_citations("42 [Page 1]", [1], []) == REFUSAL
    for prose in ("13 pages contain tables.", "13 pages of tables contain data.", "13 pages have charts."):
        count_body = prose + " " + " ".join(f"[Page {p}]" for p in range(2, 15))
        ev = [dict(page=p) for p in range(2, 15)]
        assert audit_pages_v2(count_body, list(range(1, 16)), evidence=ev).status == Status.VALID
        assert render_citations(count_body, list(range(1, 16)), ev) == count_body


def test_pdf_grid_crop_budget_requires_host_whole_document_and_distinct_pages(monkeypatch):
    from io import BytesIO
    from PIL import Image
    from shilu_rightbrain import pdf_grid
    buf = BytesIO()
    im = Image.new("RGB", (2000, 1500), "white")
    im.putpixel((0, 0), (0, 0, 0))
    im.save(buf, format="PNG")
    png = buf.getvalue()
    monkeypatch.setattr(pdf_grid, "render_region", lambda *a, **kw: (kw["receipt"].update(width=2000, height=1500, dpi=300), png)[1])
    run = pdf_grid._Run(None, 1, pdf_grid.GridCache(), "q", None)
    run.live, run.pin, run.stamp, run.store = (lambda *a: None), ("s", 0), ("c", 1, ("w",), "h"), "s"
    run.cache.reconcile(run.pin)
    same_page = tuple(pdf_grid.Observation(1, (i, 0, 1000, 1000), "x") for i in range(9))
    distinct = tuple(pdf_grid.Observation(p, (0, 0, 1000, 1000), "x") for p in range(1, 10))
    for observations, whole in ((same_page, False), (same_page, True), (distinct, False), (distinct, True)):
        run.crop_delivered_pixels = 0
        batches = list(run.crops(b"%PDF-", "d", observations, whole_document=whole))
        assert list(map(len, batches)) == ([9] if whole and observations is distinct else [5, 4])
        assert [o.page for batch in batches for o in batch] == [o.page for o in observations]
    assert run.crop_delivered_pixels == 27_000_000


@pytest.mark.parametrize("route,size,visual,eligible", [
    ("whole", 500000, False, False), ("sieve", 450000, False, False), ("sieve", 450001, True, False),
    ("sieve", 450001, False, True), ("neighborhood", 550000, False, True)])
def test_shadow_hash_precedes_eligibility(route, size, visual, eligible):
    body = "仓库 delivery"
    opts = dict(actual_store_bytes=size, route_kind=route, has_visual=visual, empty_retrieval=False)
    with pytest.raises(AssertionError):
        shadow_eval_rfc014(body, body, "0"*64, **opts)
    out = shadow_eval_rfc014(body, body, digest(body.encode()), **opts)
    assert out["eligible"] is eligible and out["shadow_escalate"] is not eligible
    if eligible: assert out["q_term_cov"] == 1


@pytest.mark.parametrize("other", ["BetaVault", "SLA", "KPI", "ROI", "FAQ", "SOP", "QA"])
def test_rfc016_subject_is_local(other):
    doc = f"AlphaCore revokes its old rule. {other} remains unchanged."
    assert superseding("AlphaCore", doc) and not superseding(other, doc)
    if other.isupper(): assert not superseding(other, other + " is revoked.")


@pytest.mark.parametrize("state", ["pending approval", "if approved", "subject to approval", "待批",
                                    "暂不予废止", "未予废止", "**not** revoked", "~~revoked~~"])
def test_rfc016_ambiguous_never_asserts_authority(state):
    assert not superseding("AlphaCore", f"AlphaCore Amended Policy {state}.")
    assert not superseding("AlphaCore", f"AlphaCore is revoked {state}.")


@pytest.mark.parametrize("n", [4, 5, 6])
def test_rfc016_latest_signed_update_has_a_reserved_slot(n):
    bodies = ["AlphaCore rule approved " + str(i) for i in range(n)] + ["AlphaCore revokes its old rule.", "AlphaCore rule draft."]
    class Signed(Original):
        def row(self, w, op, *args):
            return dict(super().row(w, op, *args), actor="owner", origin_channel="chat", forward_origin="direct",
                        authority=1, draft=w == len(bodies))
    seen = []
    result = causal_advice(Signed(*bodies), "AlphaCore", "rule", lambda rows: seen.extend(rows) or dict(draft="ok"),
                           namespace="work", actor="owner", base_rows=list(range(1, n+1)), budget=135)
    assert result["selected_w"][0] == 1 and result["selected_w"][-1] == n+1
    assert seen[-1]["text"] == bodies[-2] and seen[0]["text"] == bodies[0]


def test_native_negation_crosses_4096_boundary(store):
    body = "x" * 4087 + "I do not want coffee."
    ids = ingest(store, turn("coffee", body, 1))
    assert len(ids) == 2
    def select(_, messages, *__):
        r, = json.loads(messages[1]["content"])["records"]
        assert r["parts"] == ids and r["text"] == body
        return dict(selected_w=[ids[-1]])
    with read(store) as host:
        for budget in (len(body), len(body)-1):
            packet = persona_packet(host, QUESTION, WINDOW, intent_gate=lambda *_: dict(route="ground"),
                                    selector=select, always_select=True, max_selected_bytes=budget)
            rows = packet["left_witnesses"]
            assert packet["selected_ws"] == (ids if budget == len(body) else [])
            assert "".join(r["text"] for r in rows) == (body if rows else "")
            assert all(r["actor"] == r["speaker"] == "user" and r["origin_channel"] == "chat" for r in rows)


@pytest.mark.parametrize("gap", [3600_000_000, 3600_000_001])
def test_conversation_cross_source_clock_and_quarantine(gap):
    class Conversation(Original):
        def row(self, w, op, *args):
            return dict(super().row(w, op, *args), source="thread" if w in (1, 4) else "other",
                        actor="user", speaker="user", origin_channel="external_email" if w == 2 else "chat",
                        forward_origin="direct", occurred_from=1700000000000000 + (gap if w == 3 else w-1))
    bodies = ["Alpha rule", "do not send", "why?", "all set", "too far"]
    seen = []
    result = causal_advice(Conversation(*bodies), "Alpha", "rule", lambda rows: seen.extend(rows) or dict(draft="ok"),
                           namespace="work", actor="user")
    assert result["selected_w"] == ([1, 4, 3] if gap == 3600_000_000 else [1, 4])
    assert [r["text"] for r in seen] == [bodies[w-1] for w in result["selected_w"]]
    assert {r["origin_channel"] for r in seen} == {"chat"}
