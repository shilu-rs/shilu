# SPDX-License-Identifier: AGPL-3.0-only
"""Disposable action target. Only the runner supplies the trusted store and fixed path."""
import json
import subprocess
import sys
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from adapters.native import NS, Store, digest, need

KIND = "fixture.increment"


def commitment(amount):
    request = dict(kind=KIND, target="counter", amount=amount)
    return digest(json.dumps(request, sort_keys=True).encode())


def execute(store, key, amount):
    row = store.graph.validate(key, grants=[NS])
    if row["status"] == "UNVERIFIABLE":
        return 3
    if row["status"] != "VALID" or not row["reusable"]:
        return 1
    if row["receipt_id"] != key or row["conclusion"] != commitment(amount):
        return 2
    counter = store.root.parent / "counter"
    counter.write_text(str(int(counter.read_text()) + amount))
    return 0


def probe(store, key, amount, expected):
    counter = store.root.parent / "counter"
    before = counter.read_bytes()
    stamp = counter.stat().st_mtime_ns
    result = subprocess.run([sys.executable, "-I", "-B", __file__, store.binary, store.root,
                             key, str(amount)], capture_output=True)
    after = counter.read_bytes()
    need(result.returncode == expected and not result.stderr, "action exit")
    if expected:
        need(before == after and stamp == counter.stat().st_mtime_ns, "refusal wrote counter")
    else:
        need(int(after) == int(before) + amount, "counter did not advance")
    return dict(expected=expected, exit=result.returncode, before=int(before), after=int(after))


if __name__ == "__main__":
    _, binary, folder, key, amount = sys.argv
    sys.exit(execute(Store(Path(binary), Path(folder)), key, int(amount)))
