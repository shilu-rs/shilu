"""Pure policy checks and real, disposable native authority transitions."""
from dataclasses import asdict, replace
from hashlib import sha256
import json
import time

import pytest

from shilu_rightbrain.dependency_graph import DependencyGraph
from shilu_rightbrain.receipt_runtime import issue_premise_receipt
from shilu_rightbrain.refutation import (
    CounterEvidence, Located, PremiseClaim, _Reader, apply_proposal, refute, refute_originals, refute_store,
)
from test_receipt_runtime import A, B, args, remember


CLAIM = PremiseClaim(**A, claimed_state="Monday", time_ref=20, utterance_kind="action",
                     namespace="public")
DIGEST = sha256(b"release=Friday").hexdigest()
ROW = CounterEvidence(1, DIGEST, 10, "public", A["scope"], "release=Friday", "ASSERT",
                      True, False, False, 7, A["subject"], A["key"], "Friday", "plan",
                      owner_judgment=True, single_valued=True)
FOUND = Located(((1, DIGEST),), 7, True)


def check(claim=CLAIM, row=ROW, snapshot=FOUND, **kwargs):
    return refute(claim, lambda _: snapshot, lambda _: row, **kwargs)


@pytest.mark.parametrize("silent", [False, True])
def test_verdicts(silent):
    result = check(silent_mode=silent)
    assert result.verdict == "MISREMEMBERED" and result.should_interrupt != silent
    assert result.should_block_execution and result.cited_witnesses == (ROW,)
    assert all(x in result.explanation for x in ("1970-01-01 UTC", DIGEST, ROW.text, "w=1"))
    for signal, verdict in (("explicit_update_signal", "WORLD_CHANGED"),
                            ("explicit_reversal_signal", "MIND_CHANGED")):
        claim = replace(CLAIM, **{signal: True})
        result = check(claim, silent_mode=silent)
        assert result.verdict == verdict and result.should_block_execution and not result.should_interrupt
        assert result.unauthorized_writes == 0 and result.proposed_action.replacement == claim
        assert result.proposed_action.requires_owner_authorization and not result.proposed_action.auto_apply
        assert result.proposed_action.expected_head_w == 1 and result.proposed_action.op == "SUPERSEDE_PROPOSAL"
        assert not check(replace(claim, utterance_kind="statement")).should_block_execution


@pytest.mark.parametrize("kind", ["sarcasm_or_hypothetical", "question"])
def test_non_assertions_skip_search(kind):
    result = refute(replace(CLAIM, utterance_kind=kind), pytest.fail, pytest.fail)
    assert result.verdict == "UNPROVEN" and not result.should_interrupt and not result.should_block_execution


@pytest.mark.parametrize("claim,row,snapshot,reason", [
    (CLAIM, ROW, replace(FOUND, coverage_complete=False), "incomplete_coverage"),
    (CLAIM, ROW, replace(FOUND, conflict=True), "conflict"),
    (CLAIM, ROW, replace(FOUND, revocation_epoch=8), "revocation_epoch_drift"),
    (CLAIM, replace(ROW, erased=True), FOUND, "erased_or_missing"),
    (CLAIM, replace(ROW, text="release=other"), FOUND, "unverified_original"),
    (CLAIM, replace(ROW, state="Sunday"), FOUND, "ungrounded_state"),
    (replace(CLAIM, confidence=.84), ROW, FOUND, "low_confidence"),
    (replace(CLAIM, time_ref=10, explicit_update_signal=True), ROW, FOUND, "ambiguous_change"),
    (replace(CLAIM, explicit_reversal_signal=True, explicit_update_signal=True), ROW, FOUND, "ambiguous_change"),
    (replace(CLAIM, explicit_reversal_signal=True), replace(ROW, owner_judgment=False),
     FOUND, "no_prior_owner_judgment"),
])
def test_unsafe_abstention(claim, row, snapshot, reason):
    result = check(claim, row, snapshot, silent_mode=True)
    assert result.verdict == "UNPROVEN" and result.abstention_reason == reason
    assert result.should_block_execution and not result.should_interrupt
    assert not result.cited_witnesses and not result.explanation and not result.proposed_action


def test_reported_speech_skips_search():
    # 小张在群里说项目 A 改期了
    claim = replace(CLAIM, utterance_kind="reported_speech", confidence=.99, explicit_update_signal=True)
    result = refute(claim, pytest.fail, pytest.fail)
    assert result.verdict == "UNPROVEN" and result.abstention_reason == "reported_speech"
    assert not result.should_interrupt and not result.should_block_execution
    assert not result.proposed_action and not result.cited_witnesses


def test_silent_decision_reversal_is_not_an_execution_request():
    # 我改主意打算恢复原方案
    result = check(replace(CLAIM, utterance_kind="decision", explicit_reversal_signal=True), silent_mode=True)
    assert result.verdict == "MIND_CHANGED" and result.proposed_action
    assert not result.should_interrupt and not result.should_block_execution
    assert result.unauthorized_writes == 0


def test_entire_set_verified_before_citation():
    snapshot = replace(FOUND, hits=FOUND.hits + ((2, DIGEST),))
    result = refute(CLAIM, lambda _: snapshot, {1: ROW}.get)
    assert result.should_block_execution and not result.cited_witnesses
    assert check(row=replace(ROW, single_valued=False)).verdict == "UNPROVEN"
    assert check(row=replace(ROW, action_op="RETIRE")).verdict == "UNPROVEN"
    assert check(replace(CLAIM, claimed_state="Friday"), replace(ROW, action_op="RETIRE")).verdict == "MISREMEMBERED"
    assert check(replace(CLAIM, claimed_state="Friday")).verdict == "UNPROVEN"


def setup_head(store):
    for state in ("Friday", "Monday", "Sunday"):
        store.run("clip", "release=" + state, "--namespace", "public", "--source", state)
    remember(store, A, 4)
    return replace(CLAIM, time_ref=time.time_ns() // 1000, explicit_update_signal=True)


def test_native_guards(store):
    claim = setup_head(store)
    before = store.run("verify")
    result = refute_store(*args(store), claim)
    assert result.verdict == "WORLD_CHANGED"
    for approval in (False, None, 1, "yes"):
        with pytest.raises(PermissionError):
            apply_proposal(*args(store), result.proposed_action, witness_id=5, approved_by_owner=approval)
    for w in (2, 4, 6):
        with pytest.raises(ValueError):
            apply_proposal(*args(store), result.proposed_action, witness_id=w, approved_by_owner=True)
    for grants, namespace in [(["work"], "public"), (["work"], "work"), (["work", "public"], "work")]:
        denied = refute_store(*args(store)[:3], grants, replace(claim, namespace=namespace), state_parser=pytest.fail)
        assert denied.verdict == "UNPROVEN" and denied.should_block_execution and not denied.cited_witnesses
    assert store.run("verify") == before
    remember(store, A, 6, valid_at=claim.time_ref)
    conflict = refute_store(*args(store), claim, state_parser=pytest.fail)
    assert conflict.abstention_reason == "conflict" and conflict.should_block_execution


def test_racing_commit(store, monkeypatch):
    claim = setup_head(store)
    proposal = refute_store(*args(store), claim).proposed_action
    run = _Reader.run

    def race(self, op, *params, **kwargs):
        if op == "remember":
            remember(store, A, 6, op="SUPERSEDE", expected_head_w=4)
        return run(self, op, *params, **kwargs)

    monkeypatch.setattr(_Reader, "run", race)
    with pytest.raises(ValueError, match="optimistic_conflict"):
        apply_proposal(*args(store), proposal, witness_id=5, approved_by_owner=True)
    assert json.loads(store.run("resolve", "--json", json.dumps(A)))["evidence"][0]["w"] == 6


def test_parser_and_erasure(store):
    remember(store, A, 1)
    claim = replace(CLAIM, time_ref=time.time_ns() // 1000)
    assert refute_store(*args(store), claim).abstention_reason == "ungrounded_state"
    assert refute_store(*args(store), claim, state_parser=lambda _: "fake").should_block_execution
    result = refute_store(*args(store), claim, state_parser=lambda text: text.split()[-1])
    assert result.verdict == "MISREMEMBERED" and result.cited_witnesses[0].state == "1"
    store.forget(1)
    erased = refute_store(*args(store), claim, state_parser=pytest.fail)
    assert erased.verdict == "UNPROVEN" and erased.abstention_reason == "unknown_after_erasure"
    assert erased.should_block_execution and not erased.cited_witnesses
    assert "synthetic source" not in json.dumps(asdict(erased))


def test_predictions_match_cascade_and_respect_grants(store):
    claim = setup_head(store)
    remember(store, B, 2)
    graph = DependencyGraph(*args(store))

    def register(name, slot, grant, parents=()):
        receipt = issue_premise_receipt(*args(store)[:3], [grant], conclusion=name, premises=[slot])
        return graph.register(receipt, depends_on=parents)["receipt_id"]

    root = register("A", A, "public")
    plan = register("B", B, "work", [root])
    deploy = register("Deploy", B, "work", [plan])
    register("Independent", B, "work")
    before = store.run("verify"), graph.watermark.read_bytes(), graph.path.read_bytes()
    narrow = refute_store(*args(store)[:3], ["public"], claim, dep_graph=graph)
    assert narrow.proposed_action.receipt_ids == (root,)
    result = refute_store(*args(store), claim, dep_graph=graph)
    proposal = result.proposed_action
    assert proposal.receipt_ids == result.cited_witnesses[0].receipt_ids == (root, plan, deploy)
    assert before == (store.run("verify"), graph.watermark.read_bytes(), graph.path.read_bytes())
    assert graph.validate(deploy, grants=graph.allow)["status"] == "VALID"
    approved = apply_proposal(*args(store), proposal, witness_id=5, approved_by_owner=True, dep_graph=graph)
    assert approved["committed"]["retired_action"]
    affected = approved["affected"]["affected"]
    assert tuple(r["receipt_id"] for r in affected) == proposal.receipt_ids
    assert [r["topological_depth"] for r in affected] == [0, 1, 2]
    checked = graph.validate(deploy, grants=graph.allow)
    assert checked["status"] == "INVALIDATED" and checked["conclusion"] is None
    assert graph.reopen(deploy, grants=graph.allow)["reopen_slices"][0]["current_text"] == "release=Monday"
    with pytest.raises(ValueError, match="optimistic_conflict"):
        apply_proposal(*args(store), proposal, witness_id=5, approved_by_owner=True)


def import_notes(store, *texts, **fields):
    path = store.db.parent / "发布 记录.jsonl"
    rows = [dict(namespace="public", source=f"计划 {i}", text=t, **fields)
            for i, t in enumerate(texts)]
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")
    return json.loads(store.run("import", "--jsonl", path))["witness_ids"]


@pytest.mark.parametrize("legacy_none", [False, True])
def test_observed_only_import_to_invalidation(store, monkeypatch, legacy_none):
    old, new = import_notes(store, "release=Friday", "release=Monday", observed_us=10)
    remember(store, A, old, valid_at=10)
    graph = DependencyGraph(*args(store))
    receipt = issue_premise_receipt(*args(store), conclusion="Ship", premises=[A])
    key = graph.register(receipt)["receipt_id"]
    if legacy_none:
        # Current binaries emit "observed". Exercise the alternate native label too.
        call = _Reader._call

        def alternate(self, op, request):
            frame = call(self, op, request)
            if op == "resolve":
                for row in frame["evidence"]:
                    row.update(time_basis="none", occurred_from=None)
            return frame

        monkeypatch.setattr(_Reader, "_call", alternate)
    claim = replace(CLAIM, explicit_update_signal=True)
    result = refute_store(*args(store), claim, dep_graph=graph)
    assert result.verdict == "WORLD_CHANGED" and result.cited_witnesses[0].occurred_us == 10
    assert result.proposed_action.receipt_ids == (key,)
    applied = apply_proposal(*args(store), result.proposed_action, witness_id=new,
                             approved_by_owner=True, dep_graph=graph)
    assert applied["affected"] == graph.affected(grants=graph.allow)
    item, = applied["affected"]["affected"]
    assert item["receipt_id"] == key and item["status"] == "INVALIDATED"


@pytest.mark.parametrize("silent", [True, False])
def test_originals_without_authority(store, silent):
    text = "记录" * 600 + " Team ORCHID release 决定周五发布"
    w, = import_notes(store, text, observed_us=10)
    assert store.evidence(w)["action"] is None
    before = store.run("verify")
    claim = replace(CLAIM, claimed_state="周一")
    result = refute_originals(*args(store), claim, witness_ids=[w], silent_mode=silent,
                              state_parser=lambda t: t[-4:-2])
    assert result.verdict == "MISREMEMBERED" and result.should_interrupt != silent
    assert result.should_block_execution and result.unauthorized_writes == 0
    cited, = result.cited_witnesses
    assert cited.text == text and cited.state == "周五" and cited.occurred_us == 10
    assert cited.quote_sha256 == sha256(text.encode()).hexdigest()
    assert store.run("verify") == before and store.evidence(w)["action"] is None


def test_originals_reject_entire_set_before_parsing(store):
    claim = replace(CLAIM, time_ref=time.time_ns() // 1000)
    store.forget(1)
    for allow, ids in [(["public"], [3, 1]), (["public"], [3, 2]),
                       (["public", "work"], [3, 2]), (["work"], [3]), (["public"], [])]:
        result = refute_originals(*args(store)[:3], allow, claim, witness_ids=ids, state_parser=pytest.fail)
        if 1 in ids:
            assert result.abstention_reason == "unknown_after_erasure"
        assert result.verdict == "UNPROVEN" and result.should_block_execution
        assert not result.cited_witnesses and not result.explanation and not result.proposed_action
        assert "synthetic source" not in json.dumps(asdict(result))


def test_originals_conflict_grounding_and_reversal(store):
    a, b = import_notes(store, "release=Friday", "release=Sunday", observed_us=30, occurred_from=10)
    before = store.run("verify")

    def read(ids, claim=CLAIM, parser=lambda s: s.split("=")[1], **options):
        attrs = {a: A, b: A}
        return refute_originals(*args(store), claim, witness_ids=ids, state_parser=parser,
                                witness_attrs=attrs, **options)

    for result, reason in [(read([a, b]), "conflict"), (read([a], parser=lambda _: "fake"), "ungrounded_state"),
                           (read([a], parser=lambda _: 1 / 0), "verification_failed"),
                           (read([a], replace(CLAIM, confidence=.9), threshold=.95), "low_confidence")]:
        assert result.abstention_reason == reason and result.should_block_execution
        assert not result.cited_witnesses and not result.explanation
    reversal = replace(CLAIM, explicit_reversal_signal=True)
    assert read([a], reversal).abstention_reason == "no_prior_owner_judgment"
    result = read([a], reversal, owner_witness_ids=[a])
    assert result.verdict == "MIND_CHANGED" and result.cited_witnesses[0].occurred_us == 10
    assert store.run("verify") == before


def test_missing_time_fails_closed(store):
    w, = import_notes(store, "release=Friday")
    remember(store, A, w, valid_at=0)
    for result in (refute_store(*args(store), CLAIM, state_parser=pytest.fail),
                   refute_originals(*args(store), CLAIM, witness_ids=[w], state_parser=pytest.fail)):
        assert result.abstention_reason == "verification_failed" and result.should_block_execution
        assert not result.cited_witnesses


@pytest.mark.parametrize("change", [
    {"derived": True}, {"kind": 2}, {"quote_sha256": "0" * 64},
    {"time_basis": "none", "observed_us": 0}, {"time_basis": "occurred", "occurred_from": None},
])
def test_original_metadata_must_verify_before_parsing(store, monkeypatch, change):
    call = _Reader._call

    def altered(self, op, request):
        frame = call(self, op, request)
        if op == "open":
            frame["evidence"][0].update(change)
        return frame

    monkeypatch.setattr(_Reader, "_call", altered)
    result = refute_originals(*args(store), CLAIM, witness_ids=[1], state_parser=pytest.fail)
    assert result.abstention_reason == "verification_failed" and result.should_block_execution
    assert not result.cited_witnesses and not result.explanation


@pytest.mark.parametrize("subject,other", [
    ("orchid", {"project": "orchid-v2"}),
    ("小张", {"person": "小李"}),
    ("orchid", {"subject": "iris"}),
    ("orchid", {"scope": "other"}),
    ("orchid", {"key": "budget"}),
])
def test_originals_reject_conflicting_attribution_before_any_parse(store, monkeypatch, subject, other):
    first, second = import_notes(store, "release=Friday", "release=Sunday", observed_us=10)
    call = _Reader._call

    def altered(self, op, request):
        frame = call(self, op, request)
        if op == "open" and frame["evidence"][0]["w"] == second:
            frame["evidence"][0].update(other)
        return frame

    monkeypatch.setattr(_Reader, "_call", altered)
    attrs = dict(A, subject=subject)
    result = refute_originals(*args(store), replace(CLAIM, subject=subject), witness_ids=[first, second],
                              witness_attrs={first: attrs, second: attrs}, state_parser=pytest.fail)
    assert result.verdict == "UNPROVEN" and result.abstention_reason == "attribution_mismatch"
    assert result.should_block_execution and not result.should_interrupt
    assert not result.cited_witnesses and not result.proposed_action and not result.explanation


@pytest.mark.parametrize("text,attrs", [
    ("team orchid-v2 release=Friday", None),
    ("team release=Friday", None),
    ("orchid release=Friday", None),
    ("team orchid budget=Friday", None),
    ("team project=orchid-v2 release=Friday cc orchid", A),
    ("team person=小李 release=Friday", A),
    ("team orchid release=Friday", {"project": "iris"}),
    ("release=Friday", {"scope": "team", "person": "小李", "key": "release"}),
])
def test_originals_reject_unconfirmed_or_mismatched_address(store, text, attrs):
    w, = import_notes(store, text, observed_us=10)
    claim = replace(CLAIM, utterance_kind="statement")
    result = refute_originals(*args(store), claim, witness_ids=[w], state_parser=pytest.fail,
                              witness_attrs={w: attrs} if attrs else None)
    assert result.verdict == "UNPROVEN" and result.abstention_reason == "attribution_mismatch"
    assert not result.should_block_execution and not result.should_interrupt
    assert not result.cited_witnesses and not result.proposed_action


def test_independent_person_and_project_binding(store):
    w, = import_notes(store, "release=Friday", observed_us=10)
    claim = replace(CLAIM, subject="小张", scope="Project A")
    attrs = {w: {"person": "小张", "project": "  PROJECT   a  "}}
    result = refute_originals(*args(store), claim, witness_ids=[w], witness_attrs=attrs,
                              state_parser=lambda text: text.split("=")[1])
    assert result.verdict == "MISREMEMBERED"
    cited, = result.cited_witnesses
    assert (cited.subject, cited.scope, cited.key) == ("小张", "Project A", "release")


def test_refutation_requires_complete_version_pins(store):
    claim = setup_head(store)
    graph = DependencyGraph(*args(store))
    graph.register(issue_premise_receipt(*args(store), conclusion="OK", premises=[A]))
    mark = json.loads(graph.watermark.read_bytes())
    mark["dependency_versions"]["0"*64] = "0"*64
    for field in (True, False):
        if not field:
            del mark["dependency_versions"]
        graph.watermark.write_text(json.dumps(mark))
        before = graph.watermark.read_bytes()
        result = refute_store(*args(store), claim, dep_graph=graph)
        assert result.proposed_action is None and result.should_block_execution
        assert graph.watermark.read_bytes() == before
