#!/usr/bin/env python3
"""Offline, disposable native lifecycle with an isolated, minimal adapter."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic


def exercise(binary):
    root = Path.cwd()
    sys.path.insert(0, str(root))
    from shilu_adapter import Adapter, LocalProtocolClient, ReaderCapability

    db, trust = root / "canonical.db", root / "trust"
    command = [binary, "--db", db, "--trust", trust, "--allow", "file"]
    slot = dict(subject="orchid", key="launch", scope="demo")

    def run(*args, payload=""):
        return subprocess.run([*command, *args], text=True, input=payload,
                              capture_output=True, check=True, timeout=30).stdout

    run("init")
    rows = [dict(namespace="file", source=source, text="Orchid " + source)
            for source in ("Friday", "Monday", "archive")]
    batch = json.loads(run("import", "--jsonl", "-", payload="".join(json.dumps(row) + "\n" for row in rows)))
    first, second, archive = batch["witness_ids"]
    run("index")
    hit, = json.loads(run("locate", "Friday"))["evidence"]
    assert hit["w"] == first
    original, = json.loads(run("open", str(first)))["evidence"]
    assert original["text"] == rows[0]["text"] and original["quote_sha256"] == hit["quote_sha256"]

    with LocalProtocolClient(binary, db, trust, allow=["file"], mode="cli", writable=True) as client:
        def issue():
            args = dict(op="issue", premises=[slot], conclusion="Go")
            receipt = client.verify(**args)["result"]
            scope = dict(namespaces=["file"], waterline=receipt["head_seq"], after_seq=0)
            signed = client.verify(**args, coverage_scope=scope)["result"]
            assert signed["coverage_scope"] == scope and signed["premises"] == receipt["premises"]
            check(signed, "VALID")
            return signed

        def check(receipt, expected):
            result = client.verify(op="check", records=[receipt])["result"]
            assert result["status"] == expected and result["reusable"] == (expected == "VALID"), result
            if expected != "VALID":
                assert result["conclusion"] is None
            return result["reasons"]

        action = client.remember(agent=False, witness=first, **slot)["action"]
        prior = issue()
        run("clip", "additional basis", "--namespace", "file", "--source", "delta")
        check(prior, "MUST_REREAD")
        prior = issue()
        client.remember(agent=False, witness=second, op="SUPERSEDE", target=action, **slot)
        assert check(prior, "INVALIDATED")[0]["kind"] == "premise_superseded"
        assert client.resolve(**slot)["evidence"][0]["w"] == second
        current = issue()
        plan = client.forget(witness=second)["plan"]
        erased = client.forget(witness=second, expected=plan)
        assert erased["erased_witness_ids"] == [second] and erased["keys_destroyed"] == 1
        assert not client.open(second)["evidence"] and not client.resolve(**slot)["evidence"]
        assert check(current, "INVALIDATED")[0]["kind"] == "premise_erased"
        assert client.verify().startswith("PASS")
        capability = ReaderCapability(1, ("text",), False, 0, 0, 1000, ("file",))
        adapter = Adapter(client, capability, domain_id=client.capabilities["domain_id"])
        result = adapter.read("archive", slot=slot)
        assert result["path"] == "thin" and result["ledger"]["opened"] == [archive]
        assert result["guard_calls"] == result["layer_calls"] == 0
        empty = adapter.read("Monday")
        assert empty["public_scope_empty"] and empty["abstain_policy"] and not empty["answers"]


def main():
    start = monotonic()
    repo = Path(__file__).resolve().parents[1]
    binary = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else repo / "target/release/shilu"
    with TemporaryDirectory(prefix="shilu-thin-") as tmp:
        root = Path(tmp)
        package = root / "shilu_adapter"
        shutil.copytree(repo / "packages/shilu-adapter/src/shilu_adapter", package,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        for module in ("guard.py", "layers.py"):
            (package / module).unlink(missing_ok=True)
        script = shutil.copyfile(__file__, root / "check.py")
        env = dict(HOME=tmp, TMPDIR=tmp, PATH=os.defpath)
        if os.name == "nt":
            env.update(SystemRoot=os.environ["SystemRoot"], USERPROFILE=tmp)
        subprocess.run([sys.executable, "-I", "-S", script, "--isolated", binary],
                       cwd=root, env=env, timeout=180, check=True)
    elapsed = monotonic() - start
    if elapsed > 180:
        raise SystemExit("offline lifecycle exceeded 180 seconds")
    print(f"PASS offline lifecycle {elapsed:.3f}s/180s, G5 VALID/MUST_REREAD/INVALIDATED, thin only")


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Run with assertions enabled")
    if len(sys.argv) == 3 and sys.argv[1] == "--isolated":
        exercise(sys.argv[2])
    else:
        main()
