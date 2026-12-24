"""F2 tests against synthetic, disposable sources and the public open verb."""

import json
from hashlib import sha256

import pytest

from shilu_rightbrain.evidence_set import EvidenceChanged, EvidenceSet, span_row
from shilu_rightbrain.query import execute_query


def original(w, text, **fields):
    raw = text.encode()
    digest = sha256(raw).hexdigest()
    return dict(
        w=w,
        kind=1,
        derived=False,
        text=text,
        offset=0,
        length=len(raw),
        total_bytes=len(raw),
        quote_sha256=digest,
        range_sha256=digest,
        **fields,
    )


def test_mutations_are_atomic_and_charge_escaped_bytes():
    parent = original(1, '中文 "red"\nblue <>')
    es = EvidenceSet(max_bytes=160)
    first = span_row(parent, 0, 6)
    last = span_row(parent, 13, 4)
    assert es.add(last) and es.add(first)
    assert not es.add(first) and not es.add(span_row(parent, 0, 9))
    assert [r["offset"] for r in es.rows] == [0, 13]
    before = es.render()
    assert not es.replace(1, original(2, "x" * 200))
    assert not es.remove(2) and not es.expand(original(3, "unused"))
    assert es.render() == before
    assert es.expand(parent) and not es.expand(parent)
    assert json.loads(es.render()[5:]).endswith(parent["text"])
    es.rows[0]["text"] = "forged"
    summary = es.coverage("red blue")
    assert summary["sufficient"] and summary["used_bytes"] == len(es.render().encode())
    assert summary["remaining_bytes"] == 160 - summary["used_bytes"]
    assert es.replace(1, last)
    assert es.coverage("red blue")["missing"] == ["red"]
    assert es.remove(1) and not es.rows and not es.render()
    assert es.coverage("red")["used_bytes"] == 0


def test_binding_rejects_tamper_including_rehashed_text_and_private_middle():
    full = original(1, "甲 beta", revocation_epoch=5)
    es = EvidenceSet()
    part = span_row(full, 4, 4)
    with pytest.raises(EvidenceChanged):
        es.add(dict(part))
    with pytest.raises(EvidenceChanged):
        span_row(full, 1, 1)
    es.bind(full)
    for fields in (
        {"offset": 0},
        {"length": True},
        {"quote_sha256": "0" * 64},
        {"revocation_epoch": 6},
        {"is_latest": False},
        {"head_erased": True},
        {"source": "foreign"},
        {"text": "fake", "range_sha256": sha256(b"fake").hexdigest()},
    ):
        with pytest.raises(EvidenceChanged):
            es.add(dict(part, **fields))
    assert not es.rows
    assert not es.add(span_row(original(2, "<private>inside</private>"), 9, 6))
    assert es.add(part) and es.remove(1)
    with pytest.raises(EvidenceChanged):
        es.add(original(1, "different"))


class Host:
    def __init__(self, store):
        self.store = store
        self.pages = []

    def internal(self, op, **args):
        assert op in {"open", "locate"}
        frame = json.loads(self.store.run(op, "--json", json.dumps(args)))
        if op == "open" and args.get("query"):
            self.pages.append((args, frame))
        return frame


def run(host, query="orchid", **kwargs):
    return execute_query(
        host, query, span_selection=True, namespaces=["work"], **kwargs
    )


def clip(store, text, source="file"):
    store.run("clip", text, "--namespace", "work", "--source", source)


def test_native_sentence_selection_is_opt_in_deterministic_and_exact(store):
    body = (
        "padding " * 220 + '.\nOrchid "甲" <item>.\n' + "other " * 60 + ". Orchid blue."
    )
    clip(store, body)
    host = Host(store)
    opts = {"namespaces": ["work"], "max_bytes": 180}
    old = execute_query(host, "orchid", **opts)
    assert old == execute_query(host, "orchid", span_selection=False, **opts)
    assert not host.pages and "blue" not in old["packet"]
    with pytest.raises(ValueError):
        run(host, max_bytes=32000)
    result = run(host, max_bytes=180)
    assert result == run(host, max_bytes=180)
    assert len(result["left_witnesses"]) == 2
    trace = result["trace"]
    assert trace["candidate_ws"] == old["trace"]["candidate_ws"]
    assert trace["planning"]["pages"] == 1
    assert trace["coverage"]["used_bytes"] == len(result["packet"].encode()) <= 180
    assert sum(
        r["charged_bytes"] for r in result["explain"]["budget_decisions"]
    ) == len(result["packet"].encode())
    for line, row in zip(result["packet"].splitlines(), trace["ranges"], strict=True):
        raw = body.encode()[row["offset"] : row["offset"] + row["length"]]
        assert json.loads(line[5:]).endswith(raw.decode())
        assert row["quote_sha256"] == sha256(body.encode()).hexdigest()
        assert row["range_sha256"] == sha256(raw).hexdigest()
        assert row["supporting_ws"] == [4]


def test_paging_requires_scope_root_and_continuation(store):
    clip(
        store, "".join(f"Orchid message {i} with a new statement. " for i in range(30))
    )
    host = Host(store)
    result = run(host)
    assert len(host.pages) > 1
    for (_, prior), (args, _) in zip(host.pages, host.pages[1:]):
        assert args["cursor"] == prior["cursor"]
        assert args["start"] == prior["next_start"]
        assert args["page_token"] == prior["next_page_token"]
        assert args["namespaces"] == ["work"]
    # Thirty disjoint native hits fit in a single intact original. Do not
    # pay thirty headers or drop the punctuation between the hits.
    assert len(result["left_witnesses"]) == 1
    assert all(f"Orchid message {i} " in result["packet"] for i in range(30))
    assert sum(len(page["evidence"]) for _, page in host.pages) == 30
    assert result["trace"]["ranges"][0]["length"] == result["trace"]["ranges"][0]["total_bytes"]


def test_cross_block_group_never_delivered_in_part(store):
    clip(store, "p" * 4086 + ". Orchid bright yellow. " + "x" * 500)
    result = run(Host(store))
    assert [p["supporting_ws"] for p in result["trace"]["ranges"]] == [[4, 5], [4, 5]]
    assert (
        "".join(p["text"] for p in result["left_witnesses"]) == "Orchid bright yellow."
    )
    assert len(result["packet"].splitlines()) == 2
    size = len(result["packet"].encode())
    assert not run(Host(store), max_bytes=size - 1)["packet"]


def test_no_fuzzy_merge_across_originals_or_changed_numbers(store):
    for i in range(2):
        clip(
            store,
            "Orchid component order same left and right side grade finish box quantity "
            + str(10 + i),
            f"factory-{i}",
        )
    result = run(Host(store))
    assert len({r["source"] for r in result["left_witnesses"]}) == 2
    assert not result["explain"]["dedup_drops"]


@pytest.mark.parametrize(
    "fault", ["digest", "offset", "rehashed", "revocation", "scope", "token", "parent"]
)
def test_corrupt_frame_aborts_everything(store, fault):
    clip(store, "".join(f"Orchid text {i}. " for i in range(40)))

    class Corrupt(Host):
        def internal(self, op, **args):
            page = super().internal(op, **args)
            if op == "open" and args.get("query"):
                row = page["evidence"][0]
                if fault == "digest":
                    row["quote_sha256"] = "0" * 64
                elif fault == "offset":
                    row["offset"] += 1
                elif fault == "rehashed":
                    row["text"] = "x" * row["length"]
                    row["range_sha256"] = sha256(row["text"].encode()).hexdigest()
                elif fault == "revocation":
                    page["revocation_epoch"] += 1
                elif fault == "scope":
                    row["namespace"] = "public"
                elif fault == "token":
                    page.pop("next_page_token", None)
                else:
                    row["span_end"] += 1
            return page

    with pytest.raises(EvidenceChanged):
        run(Corrupt(store))


def test_existing_multi_parent_group_survives_failed_expand_and_whole_group_removal():
    one = original(1, "abcdef")
    two = original(2, "ghijkl")
    left = dict(span_row(one, 4, 2), u=1, unit_offset=4, span_start=4, span_end=8)
    right = dict(span_row(two, 0, 2), u=1, unit_offset=6, span_start=4, span_end=8)
    es = EvidenceSet()
    es.bind(one)
    es.bind(two)
    with pytest.raises(EvidenceChanged):
        es.add(left)
    assert es.add_group([left, right])
    assert not es.expand(one) and len(es.rows) == 2
    assert es.remove(2) and not es.rows


def test_final_probe_is_verified_even_if_whole_quote_hash_survives(store):
    clip(store, "Orchid statement.")

    class Corrupt(Host):
        def internal(self, op, **args):
            frame = super().internal(op, **args)
            if op == "open" and args.get("length") == 8:
                row = frame["evidence"][0]
                row["text"] = "X" * 8
                row["range_sha256"] = sha256(b"X" * 8).hexdigest()
            return frame

    with pytest.raises(EvidenceChanged, match="final probe"):
        run(Corrupt(store))


def test_no_private_term_can_escape_its_capture_or_erasure(store):
    clip(store, "<private>" + "hidden " * 75 + ". Orchid hidden.</private>")
    assert not run(Host(store))["packet"]
    assert not run(Host(store), "synthetic", max_bytes=1)["packet"]
    store.forget(2)
    assert not run(Host(store), "synthetic")["packet"]


def test_append_restart_is_bounded_and_requires_stable_host_authority(store):
    clip(store, "Orchid original.", "first")

    class Moving(Host):
        writes = 0
        def internal(self, op, **args):
            if op == "open" and not self.writes:
                self.writes += 1
                clip(store, "Orchid second.", "second")
            return super().internal(op, **args)
    host=Moving(store)
    result=run(host,binding=lambda:"store/domain/grant-1")
    assert result["trace"]["restarts"]==1 and "second" in result["text"]
    changed=iter(("grant-1","grant-2"))
    with pytest.raises(EvidenceChanged):
        run(Host(store),binding=lambda:next(changed))
