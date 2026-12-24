import json
from datetime import datetime, timezone

import pytest
from shilu_rightbrain import query
from shilu_rightbrain.region import render_region


class Host:
    def __init__(self, store):
        self.store = store
        self.events = []

    def internal(self, op, **kwargs):
        self.events.append(op)
        return json.loads(self.store.run(op, "--json", json.dumps(kwargs)))


def test_early_stop_precedes_even_memo_lookup(store, monkeypatch):
    h = Host(store)

    def fail(*args, **kw):
        raise AssertionError("early hit must not expand")

    monkeypatch.setattr(query, "_variants", fail)

    class NoCall:
        view = fail

    p = query.execute_query(h, "synthetic source", memo_client=NoCall())
    assert p["trace"]["early_stop"] and h.events.count("locate") == 1
    assert not p["derived_cards"] and p["left_witnesses"]
    for row in p["left_witnesses"]:
        assert row["quote_sha256"] == store.evidence(row["w"])["quote_sha256"]
        assert row["forward_origin"] == "unknown"


def test_snapshot_drift_and_bad_quote_abort_the_whole_packet(store):
    class Drift(Host):
        def internal(self, op, **kwargs):
            frame = super().internal(op, **kwargs)
            if op == "open":
                frame["revocation_epoch"] += 1
            return frame

    with pytest.raises(query.EvidenceChanged):
        query.execute_query(Drift(store), "synthetic")

    class WrongQuote(Host):
        def internal(self, op, **kwargs):
            frame = super().internal(op, **kwargs)
            if op == "open":
                frame["evidence"][0]["text"] = "forged"
            return frame

    with pytest.raises(query.EvidenceChanged):
        query.execute_query(WrongQuote(store), "synthetic")


def test_bounded_calendar_anchor_and_no_import_date_promotion(store):
    h = Host(store)
    now = datetime(2026, 12, 23, 15, tzinfo=timezone.utc)
    p = query.execute_query(
        h, "what happened yesterday at the synthetic meeting?", now=now, max_bytes=128
    )
    assert len(p["packet"].encode()) <= 128
    assert not p["trace"]["early_stop"] and h.events.count("locate") <= 3
    assert p["trace"]["calendar_anchor"]["anchor"] == now.isoformat()
    assert p["trace"]["calendar_anchor"]["from_us"] == 1797897600000000
    assert not p["trace"]["utterance_anchors"]
    assert "[undated]" in p["packet"]
    for n in (0, 4):
        with pytest.raises(ValueError):
            query.execute_query(h, "synthetic", max_rounds=n)


def test_native_utterance_uses_its_own_date_and_bytes(store):
    now = datetime(2026, 12, 23, 15, tzinfo=timezone.utc)
    when = int(datetime(2026, 11, 2, 11, tzinfo=timezone.utc).timestamp() * 1e6)
    row = dict(
        source="session",
        text="yesterday the company met",
        namespace="work",
        occurred_from=when,
    )
    store.run("import", "--jsonl", make_file(store, "date.jsonl", json.dumps(row)))
    p = query.execute_query(Host(store), "company", now=now, namespaces=["work"])
    (anchor,) = p["trace"]["utterance_anchors"]
    assert anchor["anchor"].startswith("2026-11-02")
    assert anchor["quote_sha256"] == store.evidence(anchor["w"])["quote_sha256"]


def make_file(store, name, contents):
    f = store.db.parent / name
    f.write_text(contents)
    return str(f)


def test_scope_limit_and_no_derived_without_originals(store):
    host = Host(store)
    channels = query.locate_multi(host, ["synthetic", "source"], namespaces=["work"])
    assert all([r["w"] for r in entries] == [2] for entries in channels)
    assert not query.execute_query(host, "absent")["packet"]
    with pytest.raises(ValueError):
        query.locate_multi(host, ["a", "b", "c", "d"])


def test_original_png_and_crop_have_distinct_geometry_and_content():
    import pymupdf as fitz

    with fitz.open() as doc:
        page = doc.new_page(width=400, height=200)
        page.draw_rect((0, 0, 200, 200), fill=(1, 0, 0))
        page.draw_rect((200, 0, 400, 200), fill=(0, 1, 0))
        data = doc.tobytes()
    full = fitz.Pixmap(render_region(data, 1, dpi=72))
    cropped = fitz.Pixmap(render_region(data, 1, (0, 0, 0.5, 1), dpi=144))
    assert (full.width, full.height) == (400, 200)
    assert (cropped.width, cropped.height) == (400, 400)
    assert full.pixel(300, 100) == (0, 255, 0) and cropped.pixel(300, 100) == (
        255,
        0,
        0,
    )
    for box in [(0, 0, 1.1, 1), (0, 0, 0, 0), (float("nan"), 0, 1, 1)]:
        with pytest.raises(ValueError):
            render_region(data, 1, box)


def test_verified_memos_are_optional_and_never_change_the_originals(store):
    from shilu_rightbrain.memo import MemoClient

    h = Host(store)
    store.run("clip", "meeting " + "trace " * 300, "--namespace", "work", "--source", "long")
    receipt = store.client.seal("cc" * 32, "summary", [2], "meeting outcome approved")
    base = query.execute_query(h, "what happened at the meeting?")
    richer = query.execute_query(h, "what happened at the meeting?", memo_client=store.client, episode_mode="full")
    assert base["left_witnesses"] == richer["left_witnesses"]
    assert richer["derived_cards"][0]["memo_id"] == receipt["memo_id"]
    assert "observed_at=" in richer["packet"] and "scope=work" in richer["packet"]
    assert "动作前须以当下实测" in richer["packet"]
    assert richer["explain"]["budget"]["actual_derived_ratio"] <= 0.2
    with pytest.raises(query.EvidenceChanged):
        query.execute_query(
            h,
            "what happened at the meeting?",
            namespaces=["work"],
            memo_client=store.client,
        )
    forged = MemoClient(store.binary, store.db, store.db.parent, ["work"])
    with pytest.raises(query.EvidenceChanged):
        query.execute_query(h, "what happened at the meeting?", memo_client=forged)
    store.forget(2)
    assert not query.execute_query(h, "what happened at the meeting?", memo_client=store.client, episode_mode="full")[
        "derived_cards"
    ]


def test_empty_memo_only_results_never_make_a_packet(store):
    store.client.seal("dd" * 32, "summary", [1], "unmatched signal")
    assert not query.execute_query(Host(store), "unmatched signal", memo_client=store.client)[
        "packet"
    ]


def test_fixed_offset_and_missing_event_time(store):
    from datetime import timedelta

    local = timezone(timedelta(hours=8))
    now = datetime(2026, 12, 23, 2, tzinfo=local)
    instant = int(now.timestamp() * 1e6)
    docs = [
        dict(
            source=str(n),
            namespace="work",
            text=f"yesterday project {n}",
            occurred_from=t,
        )
        for n, t in enumerate([instant, 0, 11])
    ]
    store.run(
        "import",
        "--jsonl",
        make_file(store, "time.jsonl", "\n".join(map(json.dumps, docs))),
    )
    packet = query.execute_query(Host(store), "project", now=now)
    assert "2026-12-23" in packet["packet"] and "1970" not in packet["packet"]
    (anchor,) = packet["trace"]["utterance_anchors"]
    assert anchor["anchor"].endswith("+08:00") and anchor["w"] == 4


def test_reserve_only_preselection_bytes_and_release_duplicates():
    from shilu_rightbrain.packetizer import assemble_evidence_packet

    originals = [
        dict(
            w=i + 1,
            text="topic " + str(i) + " " + chr(97 + i % 26) * 404,
            relevance=50 - i,
        )
        for i in range(40)
    ]
    card = dict(text="topic secondary context " + "z" * 450, supporting_ws=[501], derived=True)
    plan = assemble_evidence_packet(
        "topic", originals, [card], 16000, plan_derived=True, explain=True
    )
    assert len(plan["derived_cards"]) == 1
    assert plan["explain"]["budget"]["left_ratio"] >= 0.8
    assert len(plan["packet"].encode()) <= 16000
    base = assemble_evidence_packet("topic", originals, [], 16000)
    duplicate = dict(card, supporting_ws=[1])
    assert (
        assemble_evidence_packet("topic", originals, [duplicate], 16000, plan_derived=True)[
            "packet"
        ]
        == base["packet"]
    )


def test_typographic_apostrophe_retains_english_expansion():
    variants = query._variants("What are some ways I can improve a design I don’t like?")
    assert variants and any(
        "design" in candidate and "ways" not in candidate for candidate in variants
    )
    assert not query._variants("ERR-184")


def test_observation_labels_do_not_merge_independent_notes(store):
    from shilu_rightbrain.history_hint import NOTICE

    store.run("clip", "roadmap " + "project " * 450, "--namespace", "work", "--source", "plan")
    notes = [
        "roadmap alpha phase approved for Q1",
        "roadmap beta budget cap is fifty thousand",
    ]
    for w, text in zip((1, 3), notes):
        store.client.seal(f"{w:064x}", "summary", [w], text)
    result = query.execute_query(
        Host(store), "what are the roadmap updates?", memo_client=store.client, episode_mode="full"
    )
    assert len(result["derived_cards"]) == 2
    assert {c["text"] for c in result["derived_cards"]} == set(notes)
    assert result["packet"].count(NOTICE) == result["packet"].count("scope=public") == 2
    assert result["explain"]["budget"]["actual_derived_ratio"] <= 0.2
    assert 2 * len(NOTICE.encode()) < result["explain"]["budget"]["derived_bytes"]


def test_habit_is_not_an_absolute_rule():
    from shilu_rightbrain.history_hint import navigation_only

    assert navigation_only("User always works from home on Fridays")
    for rule in (
        "This rule always works",
        "This command will never fail",
        "Always use this tool",
        "This policy is permanently valid",
        "这个命令永远有效",
    ):
        assert not navigation_only(rule)


@pytest.mark.parametrize(
    ("question", "topic"),
    [
        ("上次部署会议的决定是什么？", "部署"),
        ("Can you recommend something regarding the budget?", "budget"),
    ],
)
def test_old_summaries_behind_a_full_page_of_negative_decisions(
    store, monkeypatch, question, topic
):
    from shilu_rightbrain.memo import MemoClient

    store.client.seal("da" * 32, "summary", [2], f"{topic} alpha")
    original = MemoClient.view
    probes = []

    def crowded(self, **kwargs):
        if "query" not in kwargs:
            return {
                "items": [
                    dict(
                        memo_id=100 + i,
                        derived=True,
                        instruction_authority="none",
                        result_kind="navigation",
                    )
                    for i in range(100)
                ]
            }
        probes.append(kwargs["query"])
        return original(self, **kwargs)

    monkeypatch.setattr(MemoClient, "view", crowded)
    session = query._Session(Host(store), None, None)
    assert query._cards(session, store.client, question)[0]["text"] == f"{topic} alpha"
    assert topic in probes and len(probes) <= 4


def test_explicit_month_is_a_soft_civil_time_anchor():
    from datetime import timedelta

    now = datetime(2026, 1, 1, tzinfo=timezone(timedelta(hours=8)))
    anchor = query._window("What was delivered in March 2025?", now)
    assert anchor and anchor["phrase"] == "March 2025"
    assert anchor["from_us"] == int(datetime(2025, 3, 1, tzinfo=now.tzinfo).timestamp() * 1e6)
    assert anchor["until_us"] == int(datetime(2025, 4, 1, tzinfo=now.tzinfo).timestamp() * 1e6)
    assert query._window("since March 2025", now) is None
    assert query._window("March 2025 or April 2025", now) is None


def test_first_exact_hit_survives_two_correlated_expansions():
    pool = [dict(w=i, quote_sha256=str(i)) for i in range(1, 41)]
    ranked = query._merge([pool, pool[19:], pool[19:]], 4)
    assert ranked[0][0]["w"] == 1
    assert any(row["w"] == 20 for row, _ in ranked)


def test_native_second_neighbor_remains_scoped_and_uses_open(store):
    body = [
        "Earlier note",
        "Earlier follow-up",
        "Orchid quarterly release outline",
        "What changed?",
        "All units shipped on Friday.",
    ]
    rows = [
        dict(
            text=text,
            private_meta={"family_kind": "append_container", "actor": "user"},
            logical=f"p{i}",
        )
        for i, text in enumerate(body)
    ]
    source = dict(namespace="work", source="planning", records=rows)
    store.run("import", "--jsonl", make_file(store, "story.jsonl", json.dumps(source)))
    q = "What happened to the Orchid quarterly release?"
    p = query.execute_query(Host(store), q, namespaces=["work"], limit=2)
    assert "All units shipped on Friday." in p["packet"]
    assert all(r["namespace"] == "work" for r in p["left_witnesses"])
    assert len(p["trace"]["rounds"]) <= 3
    assert "Friday" not in query.execute_query(Host(store), q, namespaces=["public"])["packet"]


def test_second_neighbor_does_not_jump_withdrawal_or_ignore_pagination():
    from test_agentic import Host as Peer
    peer = Peer(*["turn"] * 8)

    class Session:
        opened = {}
        def __init__(self, gap):
            self.gap = gap
            self.starts = []

        def request(self, op, **args):
            assert op == "open" and args["witness"] == 5
            self.starts.append(args["start"])
            if args["start"] == 0:
                ids = (5, 4, 3)
                following = 3
            else:
                ids = (7, 8) if self.gap else (6, 7)
                following = None
            return {
                "evidence": [peer.row(i, "open", 0, 8) for i in ids],
                "next_start": following,
            }

    for gap in (False, True):
        s = Session(gap)
        record = dict(peer.row(5, "locate"), context_ws=[4] if gap else [4, 6])
        scores = query._context(s, [(record, 2.0)], 4, True, ())
        assert s.starts == [0, 3]
        assert (7 in scores) == (not gap)
        assert 8 not in scores and 3 in scores


def test_advice_prioritizes_active_user_context_without_authority_upgrade():
    row = dict(actor="user", length=120, forward_origin="unknown", audience_ref="unknown")
    assistant = dict(row, actor="assistant")
    for ask in (
        "Any tips for my next race?",
        "What would you recommend?",
        "能给我一些建议吗？",
    ):
        assert query._advice_prior(ask, row) > query._advice_prior(ask, assistant)
        assert query._advice_prior(ask, dict(row, actor="unknown")) == 1
        assert query._advice_prior(ask, dict(row, forward_origin="a colleague")) == 1
    for recall in (
        "What did you recommend yesterday?",
        "Remind me what the tips were",
        "你之前推荐过什么？",
    ):
        assert query._advice_prior(recall, row) == 1
    assert row["forward_origin"] == row["audience_ref"] == "unknown"


def test_zero_overlap_timeline_verifies_and_delivers_rollups_in_time_order(store):
    from shilu_rightbrain.history_hint import NOTICE

    for i, (stamp, label) in enumerate(
        [(1790000000000000, "Orchid kickoff"), (1790100000000000, "Cedar shipped")]
    ):
        store.run(
            "clip",
            f"source {i} " + chr(65 + i) * 2400,
            "--namespace",
            "work",
            "--source",
            str(i),
        )
        store.client.seal(
            f"{i + 11:064x}",
            "episode_rollup",
            [4 + i],
            json.dumps(dict(occurred_from=stamp, occurred_to=stamp, summary=label)),
        )
    store.client.seal("fa" * 32, "summary", [2], "exclude unrelated preference")
    for prompt in ("Give a chronological overview", "按时间顺序复盘"):
        result = query.execute_query(Host(store), prompt, memo_client=store.client, episode_mode="full")
        assert result["packet"].index("Orchid") < result["packet"].index("Cedar")
        assert result["packet"].count(NOTICE) == 2
        assert {r["w"] for r in result["left_witnesses"]} == {4, 5}
        assert result["explain"]["budget"]["actual_derived_ratio"] <= 0.20
    for prompt in ("What is the salary?", "What is my middle name?"):
        assert not query.execute_query(Host(store), prompt, memo_client=store.client)[
            "derived_cards"
        ]


def test_scoped_recap_never_brings_back_unrelated_old_rollups(store):
    for i in range(5):
        body = ("garden evergreen" if i < 4 else "Orchid budget") + f" milestone {i}"
        store.run(
            "clip", body + " " + chr(65 + i) * 1900, "--namespace", "work", "--source", str(i)
        )
        store.client.seal(
            f"{i + 21:064x}",
            "episode_rollup",
            [4 + i],
            json.dumps(
                dict(occurred_from=1790000000000000 + i * 1000000, summary=body + " forecast")
            ),
        )
    for prompt in ("Summarize the Orchid budget evolution", "复盘 Orchid 预算"):
        result = query.execute_query(Host(store), prompt, memo_client=store.client, episode_mode="full")
        assert "garden" not in result["packet"] and "Orchid" in result["packet"]
        assert all("garden" not in c["text"] for c in result["derived_cards"])
