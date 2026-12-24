"""Synthetic, native explicit memory round trips and failure paths."""

import json
import os
import subprocess
from contextlib import contextmanager
from hashlib import sha256

import pytest

from shilu_rightbrain.explicit import ExplicitMemory, authority_key
from shilu_rightbrain.turn_zero import Preference, render_prefix


class Host:
    """Same I/O surface as a session host, with a disposable store and lock checks."""

    def __init__(self, binary, root):
        self.argv = [binary, "--db", root / "canonical.db", "--trust", root / "trust",
                     "--allow=notes,other"]
        self.locked = False
        self.active = True
        self.requests = []
        self.imports = []
        self.erases = []
        with self.guard():
            self.run("init")

    @contextmanager
    def guard(self):
        def check():
            assert self.locked
            if not self.active:
                raise PermissionError("unbound")

        assert not self.locked
        self.locked = True
        try:
            check()
            yield check
        finally:
            self.locked = False

    def run(self, *args, data=""):
        assert self.locked
        proc = subprocess.run([*self.argv, *args], input=data, capture_output=True,
                              text=True, env={"PATH": os.defpath}, timeout=30)
        if proc.returncode:
            raise RuntimeError(proc.stderr)
        return proc.stdout

    def internal(self, tool, **args):
        return json.loads(self.run(tool, "--json", "-", data=json.dumps(args)))

    def import_jsonl(self, rows):
        row, = rows
        receipt = json.loads(self.run("import", "--jsonl", "-", data=json.dumps(row) + "\n"))
        self.imports.append((row, receipt))
        return receipt

    def remember(self, args):
        self.requests.append(args.copy())
        return json.loads(self.run("remember", "--json", json.dumps(args)))

    def forget(self, logical, *, expected=None):
        self.erases.append((logical, expected))
        flags = [] if expected is None else ["--expected", expected]
        return self.run("forget", "--logical", logical, *flags)


@pytest.fixture
def host(binary, tmp_path):
    return Host(binary, tmp_path)


def session(host, scope="work", name="one", namespace="notes"):
    return ExplicitMemory(host, session_id=name, scope=scope, namespace=namespace,
                          guard=host.guard)


def say(memory, text, **kwargs):
    return memory.turn(text, owner_direct=True, **kwargs)


def digest(text):
    return sha256(text.encode()).hexdigest()


def test_native_provenance_reopen_prefix_and_scopes(host):
    memory = session(host)
    for text in ("layout=table", "workflow=先验证再交付", "layout=other", "普通  内容"):
        result = say(memory, "记住 " + text)
        assert result["action"] == "remember" and result["quote_sha256"] == digest(text)
        assert text in result["echo"] and len(result["echo"].splitlines()) == 1
        assert host.requests[-1]["expected_head_w"] == 0
        assert host.requests[-1]["op"] == "ASSERT"
        with host.guard():
            row, = host.internal("open", witness=result["w"])["evidence"]
            assert row["text"] == text and row["actor"] == "owner"
            assert row["audience"] == ["owner"] and row["forward_origin"] == "direct"
    assert len({row[k] for row, _ in host.imports for k in ("logical", "source")}) == 8
    assert len({req["key"] for req in host.requests}) == 4
    assert not session(host, "personal").preferences()
    assert not session(host, namespace="other").preferences()
    say(session(host, "personal"), "请记住：layout=bullets")
    assert session(host, "personal").preferences()[0].value == "bullets"
    prefs = session(host, name="two").preferences()
    assert prefs == (
        Preference("layout", "table", "confirmed", "owner", "work", 1,
                   digest("layout=table"), "format"),
        Preference("workflow", "先验证再交付", "confirmed", "owner", "work", 2,
                   digest("workflow=先验证再交付"), "habit"),
    )

    def opened(w):
        p = next(p for p in prefs if p.w == w)
        row, = host.internal("open", witness=w)["evidence"]
        return dict(row, key=p.key, scope=p.scope, category=p.category,
                    domain_id=p.domain_id, direct=True, authority_confirmed=True)

    with host.guard():
        assert render_prefix(prefs, scope="work", open_witness=opened) == (
            "preference.confirmed.format.layout=table\n"
            "preference.confirmed.habit.workflow=先验证再交付\n"
        )


def test_supersede_undo_never_revives_and_fresh_assert_is_possible(host):
    memory = session(host)
    first = say(memory, "记住 layout=table")
    second = say(memory, "记住 layout=bullets")
    assert host.requests[-1] == dict(
        scope="work", subject="self", key="layout", op="SUPERSEDE", witness=second["w"],
        target=1, expected_head_w=first["w"], expected_sha256=first["quote_sha256"],
    )
    assert [p.w for p in memory.preferences()] == [second["w"]]
    undone = say(memory, "忘掉刚才那条")
    assert undone == {**second, "action": "undo", "echo": "已忘掉刚才那条。"}
    assert len(host.erases) == 2 and host.erases[0][1] is None and len(host.erases[1][1]) == 64
    with pytest.raises(ValueError):
        say(memory, "忘掉刚才那条")
    with host.guard():
        assert not host.internal("open", witness=second["w"])["evidence"]
        host.run("index", "--rebuild")
        host.run("verify")
    assert not session(host).preferences()
    fresh = say(memory, "记住 layout=table")
    assert fresh["w"] != first["w"] and host.requests[-1]["expected_head_w"] == 0
    assert [p.w for p in memory.preferences()] == [fresh["w"]]


def test_opaque_provenance_and_fresh_commitment_resolution(host):
    sid, topic, root = "synthetic-session", "项目/测试", "0123456789abcdef0123"
    options = dict(session_id=sid, scope="work", namespace="notes", guard=host.guard)
    for invalid in ("", "abc", root.upper(), root + "0", "/absolute/path", 1):
        with pytest.raises(ValueError):
            ExplicitMemory(host, **options, cwd_root=invalid)
    for invalid in (False, "public", "partner", ""):
        with pytest.raises(ValueError):
            session(host, scope=invalid)
    memory = ExplicitMemory(host, **options, topic=topic, cwd_root=root)
    result = say(memory, "记住 commitment=明天交付报告")
    row, _ = host.imports[-1]
    assert result["key"].startswith("memory:")
    assert row["private_meta"] == dict(
        actor="owner", audience_ref="owner", forward_origin="direct", scope="work",
        cwd_root=root, session_tag=digest(sid), topic_tag=digest(topic),
    )
    payload = json.dumps(row, ensure_ascii=False)
    assert sid not in payload and topic not in payload
    assert not session(host, name="fresh").preferences()
    with host.guard():
        # A fresh reader needs only the opened original, never an in-process receipt.
        opened, = host.internal("open", witness=result["w"])["evidence"]
        key = authority_key(opened)
        assert key == result["key"]
        resolved, = host.internal("resolve", subject="self", scope="work", key=key)["evidence"]
        assert resolved["w"] == result["w"] and resolved["quote_sha256"] == result["quote_sha256"]
        assert resolved["instruction_authority"] == "explicit"
    say(session(host, "personal"), "记住 layout=table")
    assert "cwd_root" not in host.imports[-1][0]["private_meta"]
    assert "topic_tag" not in host.imports[-1][0]["private_meta"]
    assert say(memory, "忘掉刚才那条")["w"] == result["w"]
    assert session(host, "personal").preferences()[0].value == "table"


def test_fail_closed_intent_authorization_and_privacy(host):
    memory = session(host)
    for bad in (False, None, "owner", 1):
        with pytest.raises(PermissionError):
            memory.turn("记住 layout=table", owner_direct=bad)
        with pytest.raises(PermissionError):
            memory.propose("layout=table", owner_direct=bad)
    for msg in ("好", "ok", "收到", "确认记住", "别记住 这条", "记住了", "你记住了吗",
                "她说记住 这条", "“记住 这条”", "> 记住 这条", "请解释：记住 layout=table",
                "提到 记住 layout=table", "以后都用表格", "layout=table", "记住", "记住  "):
        assert say(memory, msg) is None
    for text in ('"layout=table"', "“内容”", "转发：内容", "不确定？", "样例，算了",
                 "第一行\n第二行", "x\u202ey", "<private>内容", "令牌=example",
                 "access_token=sample", "Bearer abc", "api_key=sample", "字" * 342):
        assert say(memory, "记住 " + text) is None
        with pytest.raises(ValueError):
            memory.propose(text, owner_direct=True)
    assert not host.imports
    host.active = False
    with pytest.raises(PermissionError):
        memory.preferences()
    with pytest.raises(PermissionError):
        memory.propose("layout=table", owner_direct=True)
    with pytest.raises(PermissionError):
        say(memory, "记住 layout=table")


def test_proposals_are_single_turn_single_session_and_single_use(host, monkeypatch):
    memory = session(host)

    def propose():
        result = memory.propose("layout=table", owner_direct=True)
        assert "layout=table" in result["echo"] and len(result["echo"].splitlines()) == 1
        return result["nonce"]

    for msg in ("好", "ok", "收到", "同意？", "他说可以", "普通对话", "记住 layout=bullets"):
        nonce = propose()
        assert say(memory, msg, nonce=nonce) is None
        with pytest.raises(ValueError):
            say(memory, "确认记住", nonce=nonce)
    nonce = propose()
    assert say(memory, "确认记住") is None
    with pytest.raises(ValueError):
        say(memory, "确认记住", nonce=nonce)
    nonce = propose()
    with pytest.raises(ValueError):
        say(memory, "同意", nonce="wrong")
    with pytest.raises(ValueError):
        say(memory, "同意", nonce=nonce)
    nonce = propose()
    with monkeypatch.context() as m:
        m.setattr("shilu_rightbrain.explicit.monotonic", lambda: float("inf"))
        with pytest.raises(ValueError):
            say(memory, "同意", nonce=nonce)
    assert not host.imports
    for phrase in ("确认记住", "就这样记", "可以记住", "记下来吧", "好，记住", "同意。"):
        nonce = propose()
        with pytest.raises(ValueError):
            say(session(host, name="other"), phrase, nonce=nonce)
        result = say(memory, phrase, nonce=nonce)
        assert result["key"] == "layout" and result["quote_sha256"] == digest("layout=table")
        with pytest.raises(ValueError):
            say(memory, phrase, nonce=nonce)
    assert len(host.imports) == 6


def test_stale_proposal_and_undo_reject_aba_even_with_identical_digest(host):
    old, other = session(host), session(host, name="other")
    first = say(old, "记住 layout=table")
    pending = old.propose("layout=paragraphs", owner_direct=True)
    say(other, "记住 layout=bullets")
    current = say(other, "记住 layout=table")
    assert first["quote_sha256"] == current["quote_sha256"] and first["w"] != current["w"]
    with pytest.raises(ValueError, match="stale proposal"):
        say(old, "确认", nonce=pending["nonce"])
    with pytest.raises(ValueError, match="stale undo"):
        say(old, "忘掉刚才那条")
    assert len(host.imports) == 3 and not host.erases
    assert [p.w for p in old.preferences()] == [current["w"]]


@pytest.mark.parametrize("field", ["expected_head_w", "expected_sha256"])
def test_native_cas_rejection_erases_only_failed_import(host, monkeypatch, field):
    memory = session(host)
    first = say(memory, "记住 layout=table")
    real = host.remember

    def conflict(args):
        assert args["op"] == "SUPERSEDE"
        wrong = 0 if field == "expected_head_w" else "0" * 64
        return real({**args, field: wrong})

    monkeypatch.setattr(host, "remember", conflict)
    with pytest.raises(RuntimeError, match="optimistic_conflict"):
        say(memory, "记住 layout=bullets")
    failed = host.imports[-1][1]
    assert host.erases[0] == (failed["logical_tags"][0], None)
    assert host.erases[1][1] and len(host.erases) == 2
    with host.guard():
        assert not host.internal("open", witness=failed["witness_ids"][0])["evidence"]
        assert not host.internal("locate", query="bullets")["evidence"]
        host.run("verify")
    assert [p.w for p in memory.preferences()] == [first["w"]]


def test_competing_first_assert_cannot_be_overwritten(host, monkeypatch):
    memory = session(host)
    real = host.remember

    def race(args):
        assert args["expected_head_w"] == 0
        other = dict(host.imports[0][0], text="layout=bullets", source="rival", logical="rival")
        rival = host.import_jsonl([other])["witness_ids"][0]
        real(dict(args, witness=rival))
        return real(args)

    monkeypatch.setattr(host, "remember", race)
    with pytest.raises(RuntimeError, match="optimistic_conflict"):
        say(memory, "记住 layout=table")
    assert [p.value for p in session(host).preferences()] == ["bullets"]
    with host.guard():
        assert not host.internal("open", witness=1)["evidence"]
        host.run("verify")


def test_lost_acknowledgements_do_not_duplicate_or_erase_committed_head(host, monkeypatch):
    memory = session(host)
    say(memory, "记住 layout=table")
    real_import, real_remember = host.import_jsonl, host.remember

    def lost_import(rows):
        real_import(rows)
        monkeypatch.setattr(host, "import_jsonl", real_import)
        raise TimeoutError

    def lost_action(args):
        real_remember(args)
        raise TimeoutError

    monkeypatch.setattr(host, "import_jsonl", lost_import)
    monkeypatch.setattr(host, "remember", lost_action)
    latest = say(memory, "记住 layout=bullets")
    assert host.imports[-1][1]["skipped_idempotent"] == 1
    assert latest["w"] == 2 and not host.erases
    assert [p.w for p in session(host).preferences()] == [latest["w"]]
    assert say(memory, "忘掉刚才那条")["w"] == latest["w"]


def test_native_undo_rejects_plan_changed_after_validation(host, monkeypatch):
    memory = session(host)
    latest = say(memory, "记住 layout=table")
    real = host.forget

    def race(logical, *, expected=None):
        if expected:
            host.import_jsonl([dict(namespace="notes", source="race", text="side write")])
        return real(logical, expected=expected)

    monkeypatch.setattr(host, "forget", race)
    with pytest.raises(RuntimeError, match="unexpected erasure plan"):
        say(memory, "忘掉刚才那条")
    assert [p.w for p in memory.preferences()] == [latest["w"]]
    with pytest.raises(ValueError):
        say(memory, "忘掉刚才那条")
    assert len(host.erases) == 2


def test_same_commitment_is_independent_and_cannot_masquerade_as_preference(host):
    memory = session(host)
    text = "commitment=周五确认交付"
    offer = memory.propose(text, owner_direct=True)
    first = say(memory, "可以，记下来", nonce=offer["nonce"])
    second = say(memory, "记住 " + text)
    assert first["key"] != second["key"] and first["quote_sha256"] == second["quote_sha256"]
    assert not memory.preferences()
    assert say(memory, "忘掉刚才那条")["w"] == second["w"]
    with host.guard():
        opened, = host.internal("open", witness=first["w"])["evidence"]
        live, = host.internal("resolve", scope="work", subject="self",
                              key=authority_key(opened))["evidence"]
        assert live["w"] == first["w"]
        for bad in (dict(text="layout=table"), dict(truncated=True), dict(source="")):
            with pytest.raises(ValueError):
                authority_key(dict(opened, **bad))


def test_challenged_head_is_neither_visible_nor_an_empty_slot(host):
    memory = session(host)
    result = say(memory, "记住 layout=table")
    with host.guard():
        host.remember(dict(op="CHALLENGE", subject="self", scope="work", key="layout",
                           witness=result["w"], target=1, expected_head_w=result["w"]))
    assert not memory.preferences()
    for msg in ("记住 layout=bullets", "忘掉刚才那条"):
        with pytest.raises(ValueError):
            say(memory, msg)
    assert len(host.imports) == 1 and not host.erases


def test_import_with_missing_provenance_is_revoked_before_assert(host, monkeypatch):
    real = host.import_jsonl

    def remove_provenance(rows):
        del rows[0]["private_meta"]["forward_origin"]
        return real(rows)

    monkeypatch.setattr(host, "import_jsonl", remove_provenance)
    with pytest.raises(ValueError, match="invalid explicit witness"):
        say(session(host), "记住 layout=table")
    assert not host.requests and len(host.erases) == 2
    with host.guard():
        assert not host.internal("open", witness=1)["evidence"]
        host.run("verify")


def test_reported_success_without_an_assertion_is_compensated(host, monkeypatch):
    monkeypatch.setattr(host, "remember", lambda args: {"action": 1})
    with pytest.raises(ValueError, match="authority readback failed"):
        say(session(host), "记住 layout=table")
    with host.guard():
        assert not host.internal("open", witness=1)["evidence"]
        host.run("verify")


def test_in_lock_binding_recheck_stops_import_and_undo(host, monkeypatch):
    memory = session(host)
    real_read, real_forget = host.internal, host.forget

    def change_binding(*args, **kwargs):
        frame = real_read(*args, **kwargs)
        host.active = False
        return frame

    with monkeypatch.context() as patch:
        patch.setattr(host, "internal", change_binding)
        with pytest.raises(PermissionError):
            say(memory, "记住 layout=table")
        assert not host.imports
    host.active = True
    say(memory, "记住 layout=table")

    def switch_after_plan(*args, **kwargs):
        plan = real_forget(*args, **kwargs)
        host.active = False
        return plan

    monkeypatch.setattr(host, "forget", switch_after_plan)
    with pytest.raises(PermissionError):
        say(memory, "忘掉刚才那条")
    assert len(host.erases) == 1 and host.erases[0][1] is None
    host.active = True
    assert session(host).preferences()[0].value == "table"


def test_partial_import_receipt_and_transient_readback_failure(host, monkeypatch):
    memory = session(host)
    say(memory, "记住 layout=table")
    real_import, real_read = host.import_jsonl, host.internal

    def partial(rows):
        receipt = real_import(rows)
        monkeypatch.setattr(host, "import_jsonl", real_import)
        return dict(receipt, logical_tags=[])

    def timeout_once(tool, **args):
        if tool == "resolve" and len(host.requests) == 2:
            monkeypatch.setattr(host, "internal", real_read)
            raise TimeoutError
        return real_read(tool, **args)

    monkeypatch.setattr(host, "import_jsonl", partial)
    monkeypatch.setattr(host, "internal", timeout_once)
    result = say(memory, "记住 layout=numbered")
    assert result["w"] == 2 and host.imports[-1][1]["skipped_idempotent"] == 1
    assert not host.erases and memory.preferences()[0].value == "numbered"


@pytest.mark.parametrize("lost_ack", [True, False])
@pytest.mark.parametrize("read_error", [True, False])
def test_uncertain_supersession_never_erases_committed_head(host, monkeypatch, lost_ack, read_error):
    memory = session(host)
    say(memory, "记住 layout=table")
    real_read, real_remember = host.internal, host.remember

    def commit(args):
        receipt = real_remember(args)
        if lost_ack:
            raise TimeoutError("lost acknowledgement")
        return receipt

    def busy(tool, **kwargs):
        if tool == "resolve" and len(host.requests) == 2:
            if read_error:
                raise RuntimeError("transient read failure")
            return dict(real_read(tool, **kwargs), evidence=[], reason="no_evidence")
        return real_read(tool, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(host, "remember", commit)
        patch.setattr(host, "internal", busy)
        error = RuntimeError if read_error else (TimeoutError if lost_ack else ValueError)
        with pytest.raises(error):
            say(memory, "记住 layout=bullets")
    assert not host.erases
    assert [p.value for p in session(host).preferences()] == ["bullets"]
    with host.guard():
        host.run("verify")

@pytest.mark.parametrize("field", ["scope", "cwd_root"])
def test_import_must_preserve_native_route_before_assertion(host, monkeypatch, field):
    memory = ExplicitMemory(host, session_id="one", scope="work", namespace="notes",
                            guard=host.guard, cwd_root="a" * 20)
    real_import = host.import_jsonl

    def stripped(rows):
        del rows[0]["private_meta"][field]
        return real_import(rows)

    monkeypatch.setattr(host, "import_jsonl", stripped)
    with pytest.raises(ValueError, match="import readback failed"):
        say(memory, "记住 layout=table")
    assert not host.requests and len(host.erases) == 2
