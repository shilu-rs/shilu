"""Track 2 end-to-end tests: 0-LLM Rust outline + scan past the 512 witness ceiling."""

import json
import os
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import pytest
from shilu_rightbrain._snapshot import DeepSession, _validate_track2_frame
from shilu_rightbrain._query_session import EvidenceChanged
from shilu_rightbrain._read_boundary import scoped
from shilu_rightbrain.native_reader import NativeReader


def _shilu_bin() -> Path:
    env = os.environ.get("SHILU_V7_BIN") or os.environ.get("SHILU_TEST_BINARY")
    if env:
        return Path(env)
    return Path(__file__).resolve().parents[3] / "target/release/shilu"


def _cli(binary: Path, db: Path, trust: Path, *args: str, stdin_bytes: bytes | None = None):
    res = subprocess.run(
        [str(binary), "--db", str(db), "--trust", str(trust), "--allow", "chat", *args],
        input=stdin_bytes,
        capture_output=True,
        check=True,
    )
    return res.stdout


class _NativeHost:
    def __init__(self, reader: NativeReader):
        self.reader = reader
        self.batch_probes = reader.batch_probes

    def internal(self, op, **kwargs):
        return self.reader.internal(op, **kwargs)


def test_track2_outline_and_scan_exceed_512_cap_on_real_binary(tmp_path: Path):
    binary = _shilu_bin()
    db, trust = tmp_path / "canonical.db", tmp_path / "trust"
    _cli(binary, db, trust, "init")
    # 28 distinct sources * 20 turns = 560 matching witnesses (> 512 lexical pool cap!)
    lines = []
    for src_idx in range(28):
        for turn in range(20):
            ts = 1_700_000_000_000_000 + src_idx * 1_000_000 + turn * 1000
            lines.append(
                json.dumps(
                    {
                        "namespace": "chat",
                        "source": f"session-{src_idx:02d}",
                        "version": f"r{turn}",
                        "private_meta": {"family_kind": "append_container"},
                        "occurred_from": ts,
                        "text": f"Orion bought instrument_{src_idx:02d}_{turn:02d} guitar",
                    }
                )
            )
    _cli(binary, db, trust, "import", "--jsonl", "-", stdin_bytes=("\n".join(lines) + "\n").encode())
    _cli(binary, db, trust, "index")

    with NativeReader(binary, db, trust, ["chat"]) as reader:
        host = _NativeHost(reader)
        # First pin snapshot via one locate call.
        probe = host.internal("locate", query="Orion", namespaces=["chat"], fields="index", limit=1, kind=1)
        stamp = (probe["cursor"], probe["revocation_epoch"], probe["searchable_s"])
        session = DeepSession(host, ["chat"], None, stamp, lambda: None)

        out_rows, out_total, out_ex = session.outline("Orion", limit=64)
        assert out_total == 28 and len(out_rows) == 28 and out_ex is True
        scan_rows, scan_total, scan_ex = session.scan("Orion", limit=600)
        assert scan_total == 560 and len(scan_rows) == 560 and scan_ex is True


def test_track2_revision_chain_as_of_and_strict_pagination_validation(tmp_path: Path):
    binary = _shilu_bin()
    db, trust = tmp_path / "canonical.db", tmp_path / "trust"
    _cli(binary, db, trust, "init")
    # Blocker #2 (revision_chain heads) + Blocker #4 (as-of future isolation)
    lines = [
        json.dumps(
            {
                "namespace": "chat",
                "source": "doc-rev",
                "version": "1",
                "logical": "doc-rev-v1",
                "private_meta": {"family_kind": "revision_chain"},
                "occurred_from": int(datetime(2023, 11, 1, tzinfo=UTC).timestamp() * 1e6),
                "text": "Orion bought a Fender guitar in 2023.",
            }
        ),
        json.dumps(
            {
                "namespace": "chat",
                "source": "doc-rev",
                "version": "2",
                "logical": "doc-rev-v2",
                "private_meta": {"family_kind": "revision_chain"},
                "occurred_from": int(datetime(2023, 11, 2, tzinfo=UTC).timestamp() * 1e6),
                "text": "Orion bought a Fender Stratocaster guitar in 2023.",
            }
        ),
        json.dumps(
            {
                "namespace": "chat",
                "source": "doc-future",
                "version": "1",
                "private_meta": {"family_kind": "append_container"},
                "occurred_from": int(datetime(2025, 2, 1, tzinfo=UTC).timestamp() * 1e6),
                "text": "Orion bought a Yamaha piano in 2025.",
            }
        ),
    ]
    _cli(binary, db, trust, "import", "--jsonl", "-", stdin_bytes=("\n".join(lines) + "\n").encode())
    _cli(binary, db, trust, "index")

    with NativeReader(binary, db, trust, ["chat"]) as reader:
        assert reader.supports_outline is True and reader.supports_scan is True
        host = _NativeHost(reader)
        probe = host.internal("locate", query="Orion", namespaces=["chat"], fields="index", collapse="revision_chain", limit=4, kind=1)
        stamp = (probe["cursor"], probe["revocation_epoch"], probe["searchable_s"])

        session = DeepSession(host, ["chat"], None, stamp, lambda: None)
        out_rows, out_total, out_ex = session.outline("Orion", limit=10)
        assert out_total == 2 and out_ex is True and len(out_rows) == 2
        scan_rows, scan_total, scan_ex = session.scan("Orion", limit=10)
        assert scan_total == 2 and scan_ex is True and len(scan_rows) == 2
        w_rev2 = next(r["w"] for r in scan_rows if r["w"] == 2)
        session.originals([w_rev2])
        seed = dict(text="", images=(), ids=[w_rev2], direct=[w_rev2], snapshot=stamp, conflict=False, unknown_after_erasure=False)
        q_as_of = "What musical instruments did Orion buy as of 2024-01-01?"
        view, _ = scoped(host, q_as_of, seed, datetime(2026, 1, 1, tzinfo=UTC), None, ["chat"])
        s_as_of = DeepSession(view, ["chat"], None, stamp, lambda: None)
        s_as_of.originals([w_rev2])

    # Blocker #6 + R2 #2: all malformed/impossible pagination frames raise EvidenceChanged.
    for bad in (
        {"evidence": [{"w": 1}], "total": 3, "exhausted": True, "next_start": None},
        {"evidence": [{"w": 1}], "total": "1", "exhausted": True, "next_start": None},
        {"evidence": [{"w": 1}, {"w": 1}], "total": 2, "exhausted": True, "next_start": None},
        {"evidence": [{"w": 1}], "total": 0, "exhausted": False, "next_start": None},
        {"evidence": [{"w": 1}], "total": 1, "exhausted": False, "next_start": 1},
        {"evidence": [{"w": 1}], "total": 3, "exhausted": False, "next_start": 2},
        {"evidence": [{"w": 1}], "total": 3, "exhausted": False, "next_start": None},
    ):
        with pytest.raises(EvidenceChanged):
            _validate_track2_frame(bad, start=0, prev_total=None, seen_keys=set(), key_fn=lambda r: r["w"])


def test_track2_r2_mixed_undated_and_dated_source_under_as_of(tmp_path: Path):
    """R2 #1: source B with undated w2 + dated Nov-2023 w3 stays visible in scoped outline."""
    binary = _shilu_bin()
    db, trust = tmp_path / "canonical.db", tmp_path / "trust"
    _cli(binary, db, trust, "init")
    nov_us = int(datetime(2023, 11, 1, tzinfo=UTC).timestamp() * 1e6)
    cutoff = int(datetime(2024, 1, 2, tzinfo=UTC).timestamp() * 1e6) - 1
    lines = [
        json.dumps({"namespace": "chat", "source": "src-a", "version": "1", "private_meta": {"family_kind": "append_container"}, "observed_us": nov_us, "occurred_from": nov_us, "text": "Orion bought a cello."}),
        json.dumps({"namespace": "chat", "source": "src-b", "version": "1", "private_meta": {"family_kind": "append_container"}, "observed_us": nov_us, "text": "Orion undated note."}),
        json.dumps({"namespace": "chat", "source": "src-b", "version": "2", "private_meta": {"family_kind": "append_container"}, "observed_us": nov_us, "occurred_from": cutoff, "text": "Orion bought a violin."}),
        json.dumps({"namespace": "chat", "source": "src-c", "occurred_from": cutoff + 1, "text": "Orion bought a guitar."}),
    ]
    _cli(binary, db, trust, "import", "--jsonl", "-", stdin_bytes=("\n".join(lines) + "\n").encode())
    _cli(binary, db, trust, "index")
    with NativeReader(binary, db, trust, ["chat"]) as reader:
        host = _NativeHost(reader)
        probe = host.internal("locate", query="Orion", namespaces=["chat"], fields="index", limit=4, kind=1)
        stamp = (probe["cursor"], probe["revocation_epoch"], probe["searchable_s"])
        q_as_of = "What musical instruments did Orion buy as of 2024-01-01?"
        seed = dict(text="", images=(), ids=[1], direct=[1], snapshot=stamp, conflict=False, unknown_after_erasure=False)
        view, _ = scoped(host, q_as_of, seed, datetime(2026, 1, 1, tzinfo=UTC), None, ["chat"])
        s_as_of = DeepSession(view, ["chat"], None, stamp, lambda: None)
        out_rows, out_total, out_ex = s_as_of.outline("Orion", limit=10)
        assert out_total == 2 and out_ex is True and [r["w"] for r in out_rows] == [1, 3]
        scan_rows, scan_total, scan_ex = s_as_of.scan("Orion", limit=10)
        assert scan_total == 2 and scan_ex is True and [r["w"] for r in scan_rows] == [1, 3]
        s_as_of.originals([1])


def test_track2_legacy_v031_binary_capability_fallback(tmp_path: Path):
    env_legacy = os.environ.get("SHILU_LEGACY_V031_BIN")
    if not env_legacy:
        pytest.skip("set SHILU_LEGACY_V031_BIN to an isolated legacy build")
    legacy = Path(env_legacy).resolve(strict=True)
    db, trust = tmp_path / "canonical.db", tmp_path / "trust"
    _cli(legacy, db, trust, "init")
    rec = json.dumps({"namespace": "chat", "source": "s1", "version": "1", "private_meta": {"family_kind": "append_container"}, "text": "Orion bought a guitar."})
    _cli(legacy, db, trust, "import", "--jsonl", "-", stdin_bytes=(rec + "\n").encode())
    _cli(legacy, db, trust, "index")
    with NativeReader(legacy, db, trust, ["chat"]) as reader:
        assert reader.supports_outline is False and reader.supports_scan is False
        host = _NativeHost(reader)
        probe = host.internal("locate", query="Orion", namespaces=["chat"], fields="index", limit=1, kind=1)
        stamp = (probe["cursor"], probe["revocation_epoch"], probe["searchable_s"])
        session = DeepSession(host, ["chat"], None, stamp, lambda: None)
        assert session.outline("Orion", limit=10) == ([], 0, False)
        assert session.scan("Orion", limit=10) == ([], 0, False)
        session.originals([probe["evidence"][0]["w"]])
