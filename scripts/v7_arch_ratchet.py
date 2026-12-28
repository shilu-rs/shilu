#!/usr/bin/env python3
"""Gate the real dependency graph, SQLite schema, CLI surface and source budgets."""
import hashlib
import json
import pathlib
import re
import sqlite3
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
LIMITS = {"shilu-core": 2500, "shilu-store": 6500, "shilu-read": 6000,
          "shilu-host": 3600, "shilu": 3000, "shilu-migrate-v6": 5000}
ORDER = list(LIMITS)
EDGES = {
    "shilu-core": set(),
    "shilu-store": {"shilu-core"},
    "shilu-read": {"shilu-core", "shilu-store"},
    "shilu-host": {"shilu-core"},
    "shilu": {"shilu-core", "shilu-store", "shilu-read", "shilu-host"},
    "shilu-migrate-v6": {"shilu-core", "shilu-store"},
}
TABLES = set("store batch revision unit unit_key piece witness binding "
             "authority_action dependency revocation erasure_effect".split())


def require(ok, message):
    if not ok:
        sys.exit(f"architecture gate failed: {message}")


def cargo(*args):
    return subprocess.check_output(["cargo", *args], cwd=ROOT, text=True)


tracked = subprocess.check_output(["git", "ls-files", "-z", "*.py"], cwd=ROOT).split(b"\0")
python_sizes = {pathlib.Path(name.decode()): len((ROOT / name.decode()).read_bytes().splitlines())
                for name in tracked if name}
for src, lines in python_sizes.items():
    require(lines <= 600, f"{src} {lines}/600")
print(f"tracked Python {len(python_sizes)} files, maximum {max(python_sizes.values())}/600")
brain = ROOT / "packages/shilu-rightbrain/src"
sizes = {src: len(src.read_text().splitlines()) for src in brain.rglob("*.py")}
for src, lines in sizes.items():
    require(lines <= 600, f"{src.relative_to(ROOT)} {lines}/600")
require(0 < sum(sizes.values()) <= 10000, "shilu-rightbrain source")
print(f"shilu-rightbrain {sum(sizes.values())}/10000")

meta = json.loads(cargo("metadata", "--offline", "--locked", "--format-version", "1",
                        "--all-features"))
packages = {p["id"]: p for p in meta["packages"]}
members = set(meta["workspace_members"])
require(sorted(packages[i]["name"] for i in members) == sorted(ORDER), "5+1 members")
graph = {n["id"]: n["dependencies"] for n in meta["resolve"]["nodes"]}
total = 0
for i in sorted(members):
    package = packages[i]
    name = package["name"]
    root = ROOT / "crates" / name
    require(pathlib.Path(package["manifest_path"]) == root / "Cargo.toml", "private path")
    allowed = EDGES[name]
    direct = {d["name"] for d in package["dependencies"] if "path" in d}
    require(direct == allowed, f"{name} workspace edges {sorted(direct)}")
    if name == "shilu-host":
        require(all(d["name"] in allowed | {"serde", "serde_json", "anyhow", "hex", "clap",
                    "libc", "windows-sys", "sha2"} for d in package["dependencies"]), "host dependencies")
    for dep in package["dependencies"]:
        if "path" in dep:
            require(dep["name"] in allowed and pathlib.Path(dep["path"]) ==
                    ROOT / "crates" / dep["name"], f"{name} -> {dep['name']}")
    seen, todo = set(), [i]
    while todo:
        dep = todo.pop()
        if dep in seen:
            continue
        seen.add(dep)
        p = packages[dep]
        if dep != i:
            require((dep in members and p["name"] in allowed) or
                    (p["source"] or "").startswith("registry+"), f"{name} -> {p['name']}")
        if name == "shilu-host":
            require(not re.search(r"sqlite|^ring$|winrt|ocr|socket|tokio|network", p["name"], re.I),
                    f"host dependency {p['name']}")
        if name in ORDER[:2] or name == "shilu-host":
            require(not re.search(r"http|reqwest|hyper|ureq|openai|llm|ollama|anthropic|curl",
                                  p["name"], re.I), f"network/model dependency {p['name']}")
        todo.extend(graph[dep])
    lines = 0
    for src in root.rglob("*"):
        if src.suffix not in (".rs", ".sql") or src.relative_to(root).parts[0] == "tests":
            continue
        code = src.read_text()
        require(not re.search(r"/(?:Users|Volumes|home)/|CREATE\s+TABLE\s+(?:IF NOT EXISTS\s+)?projection_outbox",
                              code, re.I), f"private or forbidden reference in {src.name}")
        if name == "shilu-host":
            require(not re.search(r"\b(?:ring|shilu_store|shilu_read|reqwest|hyper|ureq|std::net)::", code),
                    "host bypasses port")
        if name in ("shilu", "shilu-host"):
            require("rusqlite" not in code and "sqlite3_" not in code, "host SQL access")
        if name == "shilu-read":
            require(not re.search(r"\bATTACH\b", code, re.I), "projection attaches another store")
        lines += len(code.splitlines())
    require(0 < lines <= LIMITS[name], name)
    if name != ORDER[-1]:
        total += lines
    print(f"{name} {lines}/{LIMITS[name]}")
require(total <= 20000, "production source")
db = sqlite3.connect(":memory:")
sql = (ROOT / "crates/shilu-store/src/schema.sql").read_bytes()
require(hashlib.sha256(sql).hexdigest() ==
        "38d6a2c63f6f68a5303a5628db38e155c00ecd53ccf7ba0843c978e02aac29f2", "schema 7 bytes")
db.executescript(sql.decode())
schema = {r[1]: r[5] for r in db.execute("pragma table_list")
          if not r[1].startswith("sqlite_")}
require(set(schema) == TABLES and all(schema.values()), "strict tables")
for table in schema:
    require(all(c[1].lower() != "payload_json" for c in db.execute(f"pragma table_info({table})")),
            f"generic payload in {table}")
help_text = cargo("run", "--quiet", "--locked", "--offline", "-p", "shilu", "--", "--help")
commands = set(re.findall(r"^  ([a-z][\w-]*)\s", help_text, re.M)) - {"help"}
require(commands == set("doctor init import clip locate resolve collect open remember forget verify index serve memo view waterline onboard connect sync status uninstall".split()),
        "CLI surface")
print(f"PASS production={total}/20000 strict_tables={len(schema)} commands={len(commands)} "
      f"({', '.join(sorted(commands))})")
