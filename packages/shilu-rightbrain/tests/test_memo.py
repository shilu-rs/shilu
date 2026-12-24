"""Contract tests at the exact subprocess boundary, including corrupt replies."""

import json
import subprocess
from unittest.mock import Mock

import pytest

from shilu_rightbrain.memo import MemoClient, MemoError

FLAGS = {"derived": True, "instruction_authority": "none"}
THETA = "a9" * 32
RECEIPT = {**FLAGS, "memo_id": 7, "theta": THETA, "merkle_root": "b" * 64}
SOURCE = {"w": 41, "quote_sha256": "c" * 64}
ITEM = {**RECEIPT, "result_kind": "handoff", "text": "合成便签", "proof": [SOURCE]}
VIEW = {**FLAGS, "items": [ITEM]}


def reply(value):
    return subprocess.CompletedProcess([], 0, json.dumps(value), "")


@pytest.fixture
def run(monkeypatch):
    process = Mock(return_value=reply(VIEW))
    monkeypatch.setattr(subprocess, "run", process)
    return process


@pytest.fixture
def client(tmp_path):
    return MemoClient("shilu", tmp_path / "canonical.db", tmp_path / "trust", ["project", "docs"])


def prefix(tmp_path):
    return [
        "shilu",
        "--db",
        str(tmp_path / "canonical.db"),
        "--trust",
        str(tmp_path / "trust"),
        "--allow=project,docs",
    ]


def test_each_view_rechecks_scope_and_does_not_replay_stale_text(run, tmp_path):
    grants = ["project", "docs"]
    client = MemoClient("shilu", tmp_path / "canonical.db", tmp_path / "trust", grants)
    grants.append("another")
    run.side_effect = [reply(VIEW), reply({**FLAGS, "items": []})]
    assert client.view() == VIEW
    assert client.view("合成", limit=1) == {**FLAGS, "items": []}
    assert [call.args[0] for call in run.call_args_list] == [
        prefix(tmp_path) + ["view", "--limit", "20"],
        prefix(tmp_path) + ["view", "--query-stdin", "--limit", "1"],
    ]
    assert not list(tmp_path.iterdir())


def test_option_like_query_cannot_change_grants(client, run, tmp_path):
    client.view("--allow=another", 100)
    assert run.call_args.args[0] == prefix(tmp_path) + ["view", "--query-stdin", "--limit", "100"]
    assert json.loads(run.call_args.kwargs["input"]) == {"query":"--allow=another"}


def test_seal_only_sends_contract_fields_on_stdin(client, run, monkeypatch, tmp_path):
    monkeypatch.setenv("SYNTHETIC_KEY", "never-inherit-this")
    run.return_value = reply(RECEIPT)
    text = '一条合成便签\nwith quotes " and --allow=other'
    assert client.seal(THETA, "note", range(1, 33), text) == RECEIPT
    assert run.call_args.args[0] == prefix(tmp_path) + ["memo", "seal", "--json", "-"]
    kwargs = run.call_args.kwargs
    assert kwargs["capture_output"] and not kwargs.get("shell")
    assert "SYNTHETIC_KEY" not in kwargs["env"]
    assert json.loads(kwargs["input"]) == {
        "theta": THETA,
        "result_kind": "note",
        "witnesses": list(range(1, 33)),
        "text": text,
    }
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "namespaces",
    [
        None,
        [],
        "project",
        ["project", ""],
        ["project,other"],
        ["project\0other"],
        ["*"],
        [" work"],
        ["--allow=other"],
        [123],
        {"other": False},
    ],
)
def test_namespace_grants_must_be_explicit_and_unambiguous(run, namespaces):
    with pytest.raises(ValueError):
        MemoClient("shilu", "db", "trust", namespaces)
    run.assert_not_called()


@pytest.mark.parametrize("limit", [0, -1, 101, True, 2.5, "20"])
def test_limit_must_be_bounded_integer(client, run, limit):
    with pytest.raises(ValueError):
        client.view(limit=limit)
    run.assert_not_called()


@pytest.mark.parametrize("ids", [[], [1, 1], [True], [0], [-1], ["1"], [2**63], range(1, 34)])
def test_invalid_witness_set_never_reaches_seal(client, run, ids):
    with pytest.raises(ValueError):
        client.seal(THETA, "fact", ids, "sample")
    run.assert_not_called()


@pytest.mark.parametrize(
    "theta, kind, text",
    [
        ("a" * 63, "fact", "ok"),
        ("z" * 64, "fact", "ok"),
        (THETA, "", "ok"),
        (THETA, "note", {}),
        (THETA, None, "ok"),
        (THETA, "note", " "),
    ],
)
def test_invalid_seal_payload_never_reaches_rust(client, run, theta, kind, text):
    with pytest.raises(ValueError):
        client.seal(theta, kind, [1], text)
    run.assert_not_called()


@pytest.mark.parametrize(
    "invalid",
    [
        {"instruction_authority": "explicit"},
        {"derived": 1},
        {"memo_id": True},
        {"merkle_root": "invalid"},
        {"theta": "f" * 64},
        {"text": "leak"},
    ],
)
def test_receipt_must_be_non_authoritative_and_bound_to_request(client, run, invalid):
    run.return_value = reply({**RECEIPT, **invalid})
    with pytest.raises(MemoError):
        client.seal(THETA, "summary", [41], "sample")


@pytest.mark.parametrize(
    "invalid",
    [
        {"instruction_authority": "explicit"},
        {"derived": False},
        {"memo_id": "7"},
        {"proof": []},
        {"proof": [SOURCE, SOURCE]},
        {"proof": [{"w": 41}]},
        {"proof": [{**SOURCE, "w": False}]},
        {"proof": [{**SOURCE, "quote_sha256": "not-a-hash"}]},
        {"proof": [{**SOURCE, "w": i} for i in range(1, 34)]},
        {"text": {}},
        {"result_kind": None},
        {"key": "unexpected"},
    ],
)
def test_one_bad_item_rejects_entire_view(client, run, invalid):
    run.return_value = reply({**FLAGS, "items": [ITEM, {**ITEM, "memo_id": 8, **invalid}]})
    with pytest.raises(MemoError):
        client.view()


@pytest.mark.parametrize(
    "invalid",
    [
        [],
        {},
        {**VIEW, "derived": 1},
        {**VIEW, "instruction_authority": "explicit"},
        {**VIEW, "items": {}},
        {**VIEW, "items": [ITEM, ITEM]},
    ],
)
def test_envelope_and_bound_are_mandatory(client, run, invalid):
    run.return_value = reply(invalid)
    with pytest.raises(MemoError):
        client.view(limit=1)


@pytest.mark.parametrize(
    "failure",
    [
        subprocess.TimeoutExpired(["secret-query"], 30, output="sensitive"),
        OSError("sensitive"),
        subprocess.CompletedProcess([], 1, json.dumps(VIEW), "sensitive"),
        subprocess.CompletedProcess([], 0, "sensitive\n" + json.dumps(VIEW), ""),
        subprocess.CompletedProcess([], 0, json.dumps(VIEW) * 2, ""),
        subprocess.CompletedProcess(
            [], 0, '{"derived":false,"derived":true,"instruction_authority":"none","items":[]}', ""
        ),
    ],
)
def test_failed_reads_never_fall_back_or_disclose_payload(client, run, failure, capsys):
    run.side_effect = [reply(VIEW), failure]
    assert client.view() == VIEW
    with pytest.raises(MemoError) as exc:
        client.view("secret-query")
    assert run.call_count == 2
    assert not exc.value.__context__
    assert "sensitive" not in str(exc.value) and "secret-query" not in str(exc.value)
    assert capsys.readouterr() == ("", "")
