"""Exercise two real CLI releases against one temporary schema-7 store."""

import argparse
import hashlib
import json
import shlex
import sqlite3
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path


def upgrade(old, new, version, expected_sha256, builder):
    digest = hashlib.sha256(new.read_bytes()).hexdigest()
    assert digest == expected_sha256, "unexpected candidate digest"
    with tempfile.TemporaryDirectory(prefix="shilu-upgrade-") as directory:
        root = Path(directory)

        def run(binary, *args):
            cmd = [str(binary)]
            if args != ("--version",):
                cmd += ["--db", str(root/"canonical.db"), "--trust", str(root/"trust")]
            cmd.extend(args)
            print("$", shlex.join(cmd), flush=True)
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            print(result.stdout, result.stderr, sep="", end="", flush=True)
            result.check_returncode()
            return result.stdout, result.stderr

        prior = run(old, "--version")[0].strip().removeprefix("shilu ")
        assert tuple(map(int, prior.split("."))) < tuple(map(int, version.split(".")))
        if version == "0.3.0":
            assert prior in {"0.2.0", "0.2.1"}
        run(old, "init")
        note = "Orchid migration canary"
        clip, _ = run(old, "clip", note, "--source", "erase-me")
        tag = clip.split("logical=")[1].strip()
        run(old, "clip", "Harbor survives", "--source", "retain-me")
        run(old, "index", "--rebuild")
        before = run(old, "verify")[0]
        assert before.startswith("PASS ")

        def index_version():
            connection = sqlite3.connect((root / "canonical.db.read/read.db").as_uri() + "?mode=ro", uri=True)
            try:
                return connection.execute("SELECT version FROM manifest").fetchone()[0]
            finally:
                connection.close()

        previous = index_version()
        if prior in {"0.2.0", "0.2.1"}:
            assert previous == 2
        assert run(new, "--version")[0].strip() == f"shilu {version}"
        assert run(new, "verify")[0] == before
        _, guidance = run(new, "index", "--rebuild")
        if previous != builder:
            assert f"read.db v{previous}" in guidance and "index --rebuild" in guidance
        assert index_version() == builder
        print(f"upgrade {prior} -> {version}, index {previous} -> {builder}, sha256={digest}")

        def evidence(*args):
            return json.loads(run(new, *args)[0])["evidence"]

        w = evidence("locate", "Orchid")[0]["w"]
        assert evidence("open", str(w))[0]["text"] == note
        args = ("forget", "--logical", tag)
        digest = run(new, *args)[0].split("plan=")[1].strip()
        assert "revoked" in run(new, *args, "--expected", digest)[0]
        verified = run(new, "verify")[0]
        assert verified.startswith("PASS ") and "erased=1" in verified
        for replay in (False, True):
            if replay:
                run(new, "index", "--rebuild")
            assert not evidence("locate", "Orchid")
            assert not evidence("open", str(w))
            assert evidence("locate", "Harbor")[0]["text"] == "Harbor survives"
            assert run(new, "verify")[0] == verified
        assert json.loads(run(new, "doctor")[0])["ok"]
        print("PASS upgrade, signed history, rebuild, denial, no resurrection, doctor")


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Run with assertions enabled")
    manifest = Path(__file__).resolve().parents[1] / "Cargo.toml"
    parser = argparse.ArgumentParser()
    parser.add_argument("old", type=Path)
    parser.add_argument("new", type=Path)
    parser.add_argument("--version", default=tomllib.loads(manifest.read_text())["workspace"]["package"]["version"])
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--builder", type=int, default=4)
    args = parser.parse_args()
    upgrade(args.old.resolve(strict=True), args.new.resolve(strict=True), args.version, args.sha256, args.builder)
