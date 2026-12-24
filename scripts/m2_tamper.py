"""Mutations run against disposable APFS clones only."""
import concurrent.futures
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile

os.umask(0o077)
evidence = Path(os.environ["E"]).resolve(strict=True)
original = evidence / "g1"
binary = Path(os.environ.get("CARGO_TARGET_DIR", Path(__file__).resolve().parents[1] / "target")) / "release/shilu"
cases = {
    "assertion": "UPDATE authority_action SET authority=5 WHERE a=1",
    "retirement": "UPDATE authority_action SET op=3 WHERE a=2",
    "piece": "UPDATE piece SET ciphertext=zeroblob(length(ciphertext)) WHERE u=1 AND pos=0",
    "key": "UPDATE unit_key SET key_bytes=randomblob(32) WHERE u=1",
    "witness": "UPDATE witness SET observed_us=observed_us+1 WHERE w=1",
    "receipt": "DELETE FROM erasure_effect WHERE stage=3",
    "checkpoint": "UPDATE batch SET recorded_us=recorded_us+1 WHERE s=1",
    "revival": "UPDATE unit_key SET key_bytes=randomblob(32),status=0,destroyed_s=NULL WHERE status=1",
}


def test(case):
    with tempfile.TemporaryDirectory(dir=evidence) as tmp:
        db = Path(tmp) / "canonical.db"
        subprocess.run(["cp", "-c", original / "canonical.db", db], check=True)
        with sqlite3.connect(db) as con:
            if con.execute(cases[case]).rowcount != 1:
                raise ValueError(case)
        con.close()
        out = subprocess.run([binary, "--db", db, "--trust", original / "trust", "verify"],
                             capture_output=True, text=True)
        if out.returncode != 1 or "Error:" not in out.stderr:
            raise RuntimeError(case)
        return case, out.stderr.strip().splitlines()[0]


with concurrent.futures.ThreadPoolExecutor(3) as pool:
    results = dict(pool.map(test, cases))
(evidence / "tamper.json").write_text(json.dumps(results, indent=2))
print(results)
