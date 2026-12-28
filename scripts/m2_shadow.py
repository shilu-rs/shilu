"""Run destructive M2 checks on fresh, private APFS clones only.

The shadow, vector source and output paths are supplied by the operator.
The only v6 reader is the ignored offline test in shilu/tests/shadow.rs.
"""
import concurrent.futures
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys

os.umask(0o077)
repo = Path(__file__).resolve().parents[1]
shadow, vectors, parent = (Path(x).resolve(strict=True) for x in sys.argv[1:])
mount = next(p for p in parent.parents if os.path.ismount(p))
volume = plistlib.loads(subprocess.check_output(["diskutil", "info", "-plist", mount]))
if (volume["VolumeUUID"] != os.environ["M2_VOLUME_UUID"]
        or shutil.disk_usage(parent).free < 32 * 1024**3
        or parent.name != "shilu-v7-m2-gates" or shadow.name != "shilu-v7-m1-shadow"
        or vectors.name != "search.db" or vectors.parent in parent.parents):
    raise SystemExit("unexpected source, storage or output")
if any(shadow.glob("canonical.db-*")):
    raise SystemExit("unstable source")
e = parent / "measurements"
e.mkdir()
(e / "tmp").mkdir()
os.environ.update(E=str(e), M=str(shadow), V=str(vectors), TMPDIR=str(e / "tmp"))


def run(name, args, folder=None):
    print(name, flush=True)
    env = os.environ.copy()
    if folder:
        env.update(M2_RUN=str(e / folder), CASE=folder)
    with (e / f"{name}.log").open("wb") as log:
        subprocess.run(args, cwd=repo, env=env, check=True, stdout=log, stderr=subprocess.STDOUT)


def clone(source, dest):
    if dest.exists():
        raise RuntimeError("refusing existing target")
    subprocess.run(["cp", "-cR", source, dest], check=True)


def gate(name, folder, log=None):
    run(log or name, ["cargo", "test", "--release", "--locked", "-p", "shilu", "--test",
                      "shadow", name, "--", "--exact", "--ignored", "--nocapture"], folder)
    if "1 passed; 0 failed" not in (e / f"{log or name}.log").read_text():
        raise RuntimeError("gate was skipped")


def scale():
    clone(e / "authorized", e / "expanded")
    gate("expand", "expanded")
    gate("gate03", "authorized", "baseline")
    gate("gate03", "expanded", "scaled")


def erase():
    gate("vectors", "run")
    gate("register", "run")
    clone(shadow / "ERASURE_PROOF.json", e / "ERASURE_PROOF.json")
    for case in ["pack", "repeat"]:
        clone(e / "run", e / case)
        gate("gate02", case, case)


def rebuild():
    clone(e / "authorized", e / "g1")
    gate("gate01", "g1")
    clone(e / "g1", e / "g5")
    gate("gate05", "g5")
    run("tamper", [sys.executable, "scripts/m2_tamper.py"])


run("build", ["cargo", "build", "--release", "--locked", "-p", "shilu"])
(e / "run").mkdir()
for file in ("trust", "canonical.db"):
    clone(shadow / file, e / "run" / file)
run("verify", [Path(os.environ.get("CARGO_TARGET_DIR", repo / "target")) / "release/shilu", "--db", e / "run/canonical.db", "--trust",
               e / "run/trust", "verify", "--proof", shadow / "MIGRATION_PROOF.json"])
gate("seed", "run")
clone(e / "run", e / "authorized")
clone(e / "run", e / "g4")
gate("authorize", "authorized")
with concurrent.futures.ThreadPoolExecutor(4) as pool:
    tasks = [pool.submit(fn) for fn in [scale, erase, rebuild]]
    tasks.append(pool.submit(gate, "gate04", "g4"))
    for task in tasks:
        task.result()
print("completed destructive runs", flush=True)
