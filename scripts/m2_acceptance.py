"""Validate fresh measurements and package an auditable, payload-free receipt."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

os.umask(0o077)
root = Path(sys.argv[1]).resolve(strict=True)
out = root / "measurements"
repo = Path(__file__).resolve().parents[1]


def require(ok, why):
    if not ok:
        raise RuntimeError(why)


def git(*args):
    return subprocess.check_output(["git", *args], cwd=repo, text=True).strip()


def read(name):
    return json.loads((out / name).read_text())


def write(name, body):
    path = root / name
    tmp = path.with_suffix(".new")
    tmp.write_text(json.dumps(body, indent=2, ensure_ascii=False) + "\n")
    os.replace(tmp, path)
    require(json.loads(path.read_text()) == body, "readback")


branch = git("branch", "--show-current")
require(root.name == "shilu-v7-m2-gates" and branch
        and not git("status", "--porcelain"), "expected a clean branch checkout")
commit = git("rev-parse", "HEAD")
checks = {}
for key, cmd in [
    ("fmt", ["cargo", "fmt", "--check"]),
    ("clippy", ["cargo", "clippy", "--locked", "--all-targets", "--", "-D", "warnings"]),
    ("tests", ["cargo", "test", "--locked", "--workspace"]),
    ("arch", ["python3", "scripts/v7_arch_ratchet.py"]),
]:
    with (root / f"{key}.log").open("w") as log:
        print("$", *cmd, file=log, flush=True)
        subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT, cwd=repo, check=True)
    checks[key] = "PASS"

g1 = read("g1/gate-01-rebuild.json")
g1["tampering"] = read("tamper.json")
require(g1["before"] == g1["after"] and g1["authority_actions"] > 0
        and g1["loss"] == g1["revivals"] == 0 and g1["unknown_after_erasure"]
        and len(g1["tampering"]) == 8 and g1["range"]["pieces"] == 2, "rebuild")
min_media = int(os.getenv("M2_MIN_MEDIA", "300000"))
require(min_media > 0, "invalid media floor")
g2 = [read(case + "/gate-02-erasure-extension.json") for case in ["pack", "repeat"]]
pack, repeat = read("ERASURE_PROOF.json")["experiments"]
require(pack["direct_copies"] == 1 and pack["pack_size"] > 1 and repeat["direct_copies"] > 1, "fixture")
for item, copies in zip(g2, [1, repeat["direct_copies"]]):
    require(item["units"] == copies == item["initial_vector_owners"]
            and len(item["crash_exit_71"]) == 7 and item["collateral_loss"] == item["revivals"] == 0
            and item["synthetic_before"] >= min_media, "erasure")
require(g2[0]["pack_neighbors"] == pack["pack_size"] - 1, "neighbors")
g3 = {"baseline": read("authorized/gate-03-resolve.json"), "expansion": read("expanded/expansion.json"),
      "scaled": read("expanded/gate-03-resolve.json")}
for k, case in g3["baseline"]["cases"].items():
    larger = g3["scaled"]["cases"][k]
    require(all(case[x] == larger[x] for x in ["body", "metadata", "evidence"]), "read amplification")
    require(max(case["p95_us"], larger["p95_us"]) < 100000, "latency")
for key in ["baseline", "scaled"]:
    require(all("SCAN " not in x for x in g3[key]["plans"])
            and all(x["p95_us"] < 100000 for x in g3[key]["readers"].values()), "read plan")
require(g3["expansion"]["extra_witnesses"] == 1200 * int(os.getenv("M2_BATCHES", "3000")), "scale")
g4 = read("g4/gate-04-vector-delta.json")
require(g4["real_f32_rows"] >= int(os.getenv("M2_MIN_VECTORS", "200000")) and g4["delta_rows"] == 100
        and g4["cache_arc_reused"] == g4["base_segments"] == len(g4["unchanged_base_hashes"])
        and g4["bytes_reloaded_on_append"] == g4["full_matrix_reloads"] == g4["invalid_bytes"]
        == g4["residual_target_owners"] == 0 and g4["purged_rows"] > 0, "vector")
g5 = read("g5/gate-05-host-parity.json")
require(g5["identical_triples"] == g5["cases"] and g5["dir_hits_each"] == g5["dir_notes"]
        and g5["peak_mcp_frame"] <= 6000 and g5["illegal_disclosures"] == 0, "parity")
gates = {}
for name, data, logs in [
    ("gate-01-rebuild", g1, ["verify", "authorize", "gate01", "tamper"]),
    ("gate-02-erasure-extension", g2, ["register", "pack", "repeat"]),
    ("gate-03-resolve", g3, ["expand", "baseline", "scaled"]),
    ("gate-04-vector-delta", g4, ["vectors", "gate04"]),
    ("gate-05-host-parity", g5, ["gate05"]),
]:
    report = {"commit": commit, "status": "PASS", "measurements": data,
              "logs": [f"measurements/{key}.log" for key in logs]}
    write(name + ".json", report)
    gates[name] = report
tests = (root / "tests.log").read_text()
files = [*root.glob("gate-*.json"), *out.glob("*.log"), *[root / f"{k}.log" for k in checks]]
require(git("rev-parse", "HEAD") == commit and not git("status", "--porcelain"), "checkout changed")
write("M2_ACCEPTANCE.json", {
    "status": "PASS", "commit": commit, "branch": branch, "base": git("rev-parse", "HEAD^"),
    "source": (out / "verify.log").read_text().splitlines(),
    "release_binary_sha256": hashlib.sha256((Path(os.environ.get("CARGO_TARGET_DIR", repo / "target")) / "release/shilu").read_bytes()).hexdigest(),
    "gates": gates, "checks": checks, "ratchet": (root / "arch.log").read_text().splitlines()[1:],
    "workspace_tests_passed": sum(map(int, re.findall(r"test result: ok\. (\d+) passed", tests))),
    "test_scope": [
        "The host SQL check covers the v7 CLI and MCP; external host adapters are outside M2.",
        "Cold samples reopen the store, trust and index. OS caches were not evicted.",
        "Gate 04 uses real f32 values. Rendered memory digests are load-only fixtures, never mapped to unverified v7 owners. The 100 new delta vectors are synthetic.",
        "Gate 02 injects process exit at stage boundaries. External backups, hardware faults and filesystem history are outside this experiment."
    ],
    "sha256": {str(f.relative_to(root)): hashlib.sha256(f.read_bytes()).hexdigest() for f in files},
})
print(commit, "5/5 PASS")
