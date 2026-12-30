import hashlib

import pytest

from shilu_adapter import LocalProtocolClient, ProtocolError


SLOT = dict(scope="team", subject="orchid", key="release")


@pytest.mark.parametrize("mode", ["serve", "cli"])
def test_native_entrypoints(store, mode):
    text = "Orchid proposal"
    w = store.add(text, content_sha256=hashlib.sha256(text.encode()).hexdigest())
    with store.connect(mode) as c:
        assert c.capabilities["protocol"] == 1
        assert c.capabilities["mode"] == mode
        process = c._process
        assert c.status()
        assert c.doctor()["ok"]
        assert c.waterline()["committed_s"] == 1
        assert c.verify().startswith("PASS")
        assert c.index() == "searchable_s=1"
        assert c.collect(query="Orchid")["evidence"][0]["w"] == w
        directory = c.locate(anchor_kind="content_sha256",
                             anchor_value=hashlib.sha256(text.encode()).hexdigest())
        assert directory["evidence"][0]["w"] == w
        assert c.open(w, cursor=directory["cursor"])["evidence"][0]["text"] == text
        c.remember(witness=w, agent=False, **SLOT)
        assert c.resolve(**SLOT)["evidence"][0]["w"] == w
        assert c._process is process
        assert (process is None) == (mode == "cli")
    assert process is None or process.poll() is not None


def test_negotiation_and_write_opt_in(store):
    with pytest.raises(ProtocolError):
        LocalProtocolClient(*store.paths, allow=["file"], version=2)
    with pytest.raises(ProtocolError):
        LocalProtocolClient(*store.paths, allow=["file,clip"])
    with store.connect(writable=False) as c:
        with pytest.raises(ProtocolError):
            c.remember(text="private")
        with pytest.raises(ProtocolError):
            c.forget(witness=1, expected="x")
        with pytest.raises(ProtocolError):
            c.index()


@pytest.mark.parametrize("mode", ["serve", "cli"])
def test_hot_authority_event_without_projection(store, mode):
    w = store.add("Old basis")
    store.client.remember(agent=False, witness=w, **SLOT)
    store.client.close()
    projection = store.root / "canonical.db.read"
    projection.rename(store.root / "offline")
    bounds = dict(after_seq=1, revocation_epoch=0)
    with store.connect(mode) as client:
        directory = client.locate(changes_since=bounds)
        event, = directory["evidence"]
        assert event["event"] == "authority" and "text" not in event
        frame = client.open(w, changes_since=bounds, cursor=directory["cursor"])
        assert frame["evidence"][0]["text"] == "Old basis"
        assert frame["derived_bytes_to_reader"] == 0
        with pytest.raises(ProtocolError):
            client.open(w, changes_since=dict(bounds, after_seq=2))
    result = store.adapter().read("recent", changes_since=bounds)
    assert result["ledger"]["index_bypass"] == [w] and not result["ledger"]["indexed"]
    assert result["evidence"][0]["text"] == "Old basis"
    assert not projection.exists()


def test_g5_positive_and_coverage_basis(store):
    c = store.client
    c.remember(text="Friday", agent=False, **SLOT)
    args = dict(op="issue", conclusion="Go", premises=[SLOT])
    legacy = c.verify(**args)["result"]
    scope = dict(namespaces=["file"], waterline=legacy["head_seq"], after_seq=0)
    signed = c.verify(**args, coverage_scope=scope)["result"]
    assert signed["coverage_scope"] == scope

    def check(receipt, **extra):
        return c.verify(op="check", records=[receipt], **extra)["result"]

    assert check(signed)["status"] == "VALID"
    store.add("unrelated", "clip")
    assert check(signed)["status"] == "VALID"
    changed = store.add("new words")
    assert check(legacy)["status"] == "VALID"
    for result in (check(signed), check(legacy, coverage_scope=scope)):
        assert result["status"] == "MUST_REREAD"
        assert result["conclusion"] is None and not result["reusable"]
        assert result["reasons"][0]["coordinates"] == [dict(w=changed, seq=legacy["head_seq"] + 2)]
    c.remember(text="Tuesday", agent=False, **SLOT)
    assert check(signed)["status"] == "INVALIDATED"
