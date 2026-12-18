#!/usr/bin/env python3
"""Gate the real dependency graph, SQLite schema, CLI surface and source budgets."""
import json
import pathlib
import re
import sqlite3
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
LIMITS = {"shilu-core": 2500, "shilu-store": 6500, "shilu-read": 6000,
          "shilu": 3000}
ORDER = list(LIMITS)
TABLES = set("store batch revision unit unit_key piece witness binding "
             "authority_action dependency revocation erasure_effect".split())


# Fail closed on new direct, build or transitive dependencies, even when
# their names give no indication of networking or model inference.
OFFLINE = set("""
anyhow bitflags block-buffer cc cfg-if cpufeatures crypto-common digest
fallible-iterator fallible-streaming-iterator find-msvc-tools foldhash
generic-array getrandom hashbrown hashlink jobserver libc libsqlite3-sys
pkg-config r-efi ring rusqlite sha2 shilu-core shilu-store shlex smallvec
typenum untrusted vcpkg version_check wasi windows-link windows-sys windows-targets
windows_aarch64_gnullvm windows_aarch64_msvc windows_i686_gnu
windows_i686_gnullvm windows_i686_msvc windows_x86_64_gnu
windows_x86_64_gnullvm windows_x86_64_msvc zeroize zstd zstd-safe zstd-sys
""".split())
PRIVATE = re.compile(
    r"[/\\](?:Users|Volumes|home)[/\\]|boat[-_]?mem|shilu[-_]migrate[-_]v\d+|"
    r"\bv0*6\b|CREATE\s+TABLE\s+(?:IF NOT EXISTS\s+)?projection_outbox", re.I
)


def require(ok, message):
    if not ok:
        sys.exit(f"architecture gate failed: {message}")


def cargo(*args):
    return subprocess.check_output(["cargo", *args], cwd=ROOT, text=True)


meta = json.loads(cargo("metadata", "--offline", "--locked", "--format-version", "1",
                        "--all-features"))
for manifest in ("Cargo.toml", "Cargo.lock"):
    require(not PRIVATE.search((ROOT / manifest).read_text(encoding="utf-8")), manifest)
packages = {p["id"]: p for p in meta["packages"]}
members = set(meta["workspace_members"])
require(sorted(packages[i]["name"] for i in members) == sorted(ORDER), "unexpected workspace members")
graph = {n["id"]: n["dependencies"] for n in meta["resolve"]["nodes"]}
total = 0
for i in sorted(members):
    package = packages[i]
    name = package["name"]
    root = ROOT / "crates" / name
    require(pathlib.Path(package["manifest_path"]) == root / "Cargo.toml", "private path")
    allowed = set(ORDER[:ORDER.index(name)])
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
        if name in ORDER[:2]:
            require(p["name"] in OFFLINE, f"unaudited dependency {p['name']}")
        todo.extend(graph[dep])
    lines = 0
    for src in root.rglob("*"):
        if src.suffix not in (".rs", ".sql", ".toml") or not src.is_file():
            continue
        code = src.read_text(encoding="utf-8")
        require(not PRIVATE.search(code) and not PRIVATE.search(str(src.relative_to(ROOT))), f"private or forbidden reference in {src.name}")
        if src.suffix not in (".rs", ".sql") or src.relative_to(root).parts[0] == "tests":
            continue
        if name == "shilu":
            require("rusqlite" not in code and "sqlite3_" not in code, "host SQL access")
        if name == "shilu-read":
            require(not re.search(r"\bATTACH\b", code, re.I), "projection attaches another store")
        lines += len(code.splitlines())
    require(0 < lines <= LIMITS[name], name)
    total += lines
    print(f"{name} {lines}/{LIMITS[name]}")
require(total <= 20000, "production source")
db = sqlite3.connect(":memory:")
db.executescript((ROOT / "crates/shilu-store/src/schema.sql").read_text())
schema = {r[1]: r[5] for r in db.execute("pragma table_list")
          if not r[1].startswith("sqlite_")}
require(set(schema) == TABLES and all(schema.values()), "strict tables")
for table in schema:
    require(all(c[1].lower() != "payload_json" for c in db.execute(f"pragma table_info({table})")),
            f"generic payload in {table}")
help_text = cargo("run", "--quiet", "--locked", "--offline", "-p", "shilu", "--", "--help")
commands = set(re.findall(r"^  ([a-z][\w-]*)\s", help_text, re.M)) - {"help"}
require(commands == set("init import clip locate resolve collect open remember forget verify index serve".split()),
        "CLI surface")
print(f"PASS production={total}/20000 strict_tables={len(schema)} commands={len(commands)} "
      f"({', '.join(sorted(commands))})")
