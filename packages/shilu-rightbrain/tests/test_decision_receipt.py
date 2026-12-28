"""Dependency checks use explicit independent floors and a complete commit log."""
from dataclasses import replace

import pytest

from shilu_rightbrain.decision_receipt import (
    Change, DecisionReceipt, Domain, Head, Key, NegativeRead, PositiveRead,
    Slice, State, affected, reopen, validate,
)

@pytest.fixture(autouse=True)
def native_verifier(binary, monkeypatch):
    monkeypatch.setenv("SHILU_BINARY", str(binary))


BASE = ("root", 3, 41)
DOMAIN = Domain("repo", "notes", "work")
AUTHORITY = Key(DOMAIN, "owner", "approval")
ABSENCE = Key(DOMAIN, "owner", "veto")
READ = PositiveRead(DOMAIN, 1, 20, 10, "a" * 64)
NEGATIVE = NegativeRead(ABSENCE, 10, 30, BASE, True, 0, 0, "structured")
RECEIPT = DecisionReceipt(BASE, 3, (DOMAIN,), (AUTHORITY,), (READ,), (NEGATIVE,))
HEAD = Head(BASE, 41, 3, 41, (DOMAIN,), BASE)


def delta(key=ABSENCE, **kw):
    change = Change(42, key, kw.pop("at", 11), **kw)
    return replace(HEAD, snapshot=("new", 3, 42), committed_s=42, changes=(change,))


def test_stale_reuse_denied_and_no_reopen_after_revocation_or_erasure():
    assert validate(RECEIPT, HEAD) == State.VALID
    for head in (replace(HEAD, grants=()), replace(HEAD, snapshot=("erased", 4, 41)),
                 delta(AUTHORITY, kind="revoke"), delta(kind="erase", w=1)):
        assert validate(RECEIPT, head) == State.INVALIDATED
        assert reopen(RECEIPT, head) == Slice()
    changed = delta(kind="replace", w=1, offset=29, length=2)
    assert validate(RECEIPT, changed) == State.INVALIDATED
    assert reopen(RECEIPT, changed).positive_reads == (READ,)
    assert validate(RECEIPT, delta(AUTHORITY)) == State.INVALIDATED
    assert validate(RECEIPT, delta(kind="veto")) == State.INVALIDATED


@pytest.mark.parametrize("head", [
    replace(HEAD, sequence_floor=42), replace(HEAD, epoch_floor=4),
    replace(HEAD, epoch_floor=None), replace(HEAD, sequence_floor=False),
    replace(HEAD, snapshot=("old", 3, 40), committed_s=40, sequence_floor=40),
    replace(HEAD, snapshot=("wrong", 3, 41)), replace(delta(), changes=()),
    replace(delta(), changes=(Change(43, ABSENCE, 15),)), replace(delta(), base=("other", 3, 41)),
])
def test_restore_or_missing_external_watermark_or_log_denies_reuse(head):
    assert validate(RECEIPT, head) == State.UNVERIFIABLE
    assert reopen(RECEIPT, head) == Slice()
    assert affected(head, [RECEIPT]) == (RECEIPT,)


def test_index_lag_reopens_every_dependency_and_coverage_is_conservative():
    head = replace(HEAD, committed_s=42, sequence_floor=42)
    assert validate(RECEIPT, head) == State.MUST_REREAD
    assert reopen(RECEIPT, head) == Slice((READ,), (NEGATIVE,), (AUTHORITY,), ("index_lag",))
    assert validate(RECEIPT, delta()) == State.MUST_REREAD
    assert reopen(RECEIPT, delta()) == Slice(negative_reads=(NEGATIVE,))
    for change in (dict(exhausted=False), dict(method="lexical"), dict(total=1), dict(next_start=1),
                   dict(unknown_after_erasure=True), dict(query="approval"), dict(end=10)):
        gap = replace(RECEIPT, negative_reads=[replace(NEGATIVE, **change)])
        assert not gap.negative_reads and validate(gap, HEAD) == State.MUST_REREAD


def test_unrelated_writes_never_invalidate_or_request_reread():
    unrelated = [delta(Key(DOMAIN, "other", f"item-{i}"), w=i+2) for i in range(100)]
    unrelated.extend([delta(at=30), delta(at=9, w=1, offset=30, length=5),
                      delta(at=9, w=1, offset=20, length=10, range_sha256=READ.range_sha256)])
    assert all(validate(RECEIPT, h) == State.VALID and not affected(h, [RECEIPT]) for h in unrelated)
