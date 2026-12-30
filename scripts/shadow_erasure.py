#!/usr/bin/env python3
"""Destructive acceptance on fresh DB and trust copies only. No payload output."""
import argparse
import json
import mmap
import os
import pathlib
import re
import shutil
import sqlite3
import subprocess

os.umask(0o077)
parser = argparse.ArgumentParser()
parser.add_argument("shadow", type=pathlib.Path)
args = parser.parse_args()
root = args.shadow.resolve(strict=True)
exe = pathlib.Path(__file__).resolve().parents[1] / "target/release/shilu"


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def db(folder):
    conn = sqlite3.connect((folder / "canonical.db").as_uri() + "?mode=ro&immutable=1", uri=True)
    conn.execute("PRAGMA temp_store=MEMORY")
    return conn


def run(folder, *words, trust=None, success=True):
    result = subprocess.run([exe, "--db", folder / "canonical.db", "--trust",
                             (trust or folder) / "trust", *words], text=True, capture_output=True)
    require((result.returncode == 0) == success, result.stderr or "unexpected success")
    return result.stdout.strip() if success else result.stderr.strip()


def select(conn, sql, params=()):
    return conn.execute(sql, params).fetchone()[0]


def unit_dek(conn, u):
    return select(conn, "SELECT key_bytes FROM unit_key WHERE u=? AND status=0", (u,))


def experiment(name, tag, expected, packed=None):
    folder = root / name
    folder.mkdir(mode=0o700)
    target = folder / "canonical.db"
    shutil.copyfile(root / "canonical.db", target)
    shutil.copytree(root / "trust", folder / "trust")
    conn = db(folder)
    rows = conn.execute("SELECT u,r FROM unit JOIN unit_key USING(u) "
                        "WHERE logical_record=? AND kind=1 ORDER BY u", (tag,)).fetchall()
    require(len(rows) == len({r for _, r in rows}) == expected, "copy count")
    samples = [unit_dek(conn, u) for u, _ in rows]
    samples.extend(x[0] for x in conn.execute(
        "SELECT ciphertext FROM unit JOIN piece USING(u) WHERE logical_record=?", (tag,)))
    before = select(conn, "SELECT count(*) FROM unit_key WHERE status=0")
    conn.close()
    plan = run(folder, "forget", "--logical", tag.hex())
    digest = re.search("plan=([a-f0-9]{64})", plan)[1]
    result = run(folder, "forget", "--logical", tag.hex(), "--expected", digest)
    conn = db(folder)
    destroyed = select(conn, "SELECT count(*) FROM unit JOIN unit_key USING(u) "
                       "WHERE logical_record=? AND status=1 AND key_bytes IS NULL AND destroyed_s=(SELECT max(s) FROM batch)", (tag,))
    pieces = select(conn, "SELECT count(*) FROM unit JOIN piece USING(u) WHERE logical_record=?", (tag,))
    require(destroyed == expected and not pieces, "material survived")
    live = select(conn, "SELECT count(*) FROM unit_key WHERE status=0")
    collateral = select(conn, "SELECT count(*) FROM unit JOIN unit_key USING(u) "
                        "WHERE kind=1 AND logical_record<>? AND status=1", (tag,))
    require(collateral == 0, "unrelated source record destroyed")
    neighbors = None
    if packed is not None:
        neighbors = select(conn, "SELECT count(DISTINCT u) FROM unit JOIN unit_key USING(u) "
                           "JOIN witness USING(u,r) WHERE unit.r=? AND unit.kind=1 "
                           "AND witness.kind=1 AND status=0 AND key_bytes IS NOT NULL", (packed,))
        require(neighbors == count - 1, "lost neighbor")
    conn.close()
    with target.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as image:
        hits = sum(image.find(x) >= 0 for x in samples)
        require(not hits, "target key or ciphertext in database pages")
    require(not any(folder.glob("canonical.db-*")), "SQLite sidecars remain")
    verified = run(folder, "verify")
    require(f"live={live} " in verified and f"erased={before-live} " in verified, "live set")
    repeat = run(folder, "forget", "--logical", tag.hex(), success=False)
    require("no live target" in repeat, "repeat denial")
    refused = run(root, "verify", trust=folder, success=False)
    require("rollback" in refused or "epoch" in refused or "divergence" in refused, "restore check")
    return {"name": name, "selector": tag.hex(), "direct_copies": expected,
            "revision_ids": [r for _, r in rows], "destroyed_deks": destroyed,
            "remaining_pieces": pieces, "raw_key_and_ciphertext_samples": len(samples),
            "raw_matches_after": hits, "other_occurrences_destroyed": collateral,
            "derived_erased": before-live-expected, "surviving_pack_quotes_verified": neighbors,
            "revived": expected-destroyed, "old_db_denied": refused,
            "repeat_denied": repeat, "receipt": result, "full_verify": verified}


source = db(root)
require(select(source, "SELECT count(*) FROM revocation") == 0, "not a new shadow")
packed, count = source.execute("SELECT r,count(*) FROM unit WHERE kind=1 GROUP BY r "
                               "ORDER BY count(*) DESC,r LIMIT 1").fetchone()
require(count > 1, "need a packed revision")
tag = select(source, "SELECT logical_record FROM unit WHERE r=? AND kind=1 AND logical_record IN "
             "(SELECT logical_record FROM unit WHERE kind=1 GROUP BY logical_record HAVING count(*)=1) "
             "ORDER BY u LIMIT 1", (packed,))
repeat, copies = source.execute(
    "SELECT logical_record,count(*) FROM unit WHERE kind=1 GROUP BY logical_record "
    "HAVING count(*)>1 AND count(*)=count(DISTINCT r) ORDER BY count(*) DESC,min(u) LIMIT 1"
).fetchone()
require(repeat != tag, "use independent test records")
source.close()
report = {"baseline": run(root, "verify"),
          "experiments": [dict(experiment("pack", tag, 1, packed), pack_size=count),
                          experiment("repeat", repeat, copies)]}
require(run(root, "verify") == report["baseline"], "source changed")
data = json.dumps(report, indent=2)
(root / "ERASURE_PROOF.json").write_text(data + "\n")
print(data)
