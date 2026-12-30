#!/usr/bin/env python3
"""Gate the real dependency graph, SQLite schema, CLI surface and source budgets."""

import ast
import hashlib
import json
import pathlib
import re
import sqlite3
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
LIMITS = {
    "shilu-core": 2500,
    "shilu-store": 6300,
    "shilu-read": 6000,
    "shilu-host": 3600,
    "shilu": 3200,
    "shilu-migrate-v6": 5000,
}
PRODUCTION_CRATES = frozenset(("shilu-core", "shilu-store", "shilu-read", "shilu-host", "shilu"))
PYTHON_LIMITS = {
    "shilu-rightbrain": 5500,
    "shilu-adapter": 1500,
    "shilu-parsers": 5000,
    "shilu-collectors": 2500,
    "shilu-ui": 1500,
}
EDGES = {
    "shilu-core": set(),
    "shilu-store": {"shilu-core"},
    "shilu-read": {"shilu-core", "shilu-store"},
    "shilu-host": {"shilu-core"},
    "shilu": {"shilu-core", "shilu-store", "shilu-read", "shilu-host"},
    "shilu-migrate-v6": {"shilu-core", "shilu-store"},
}
TABLES = set(
    "store batch revision unit unit_key piece witness binding "
    "authority_action dependency revocation erasure_effect".split()
)


def require(ok, message):
    if not ok:
        sys.exit(f"architecture gate failed: {message}")


def cargo(*args):
    return subprocess.check_output(["cargo", *args], cwd=ROOT, text=True)


def production_total(counts):
    total = sum(counts[name] for name in PRODUCTION_CRATES)
    require(total <= 20000, f"production source {total}/20000")
    if total > 19000:
        print(f"WARNING production source {total}/20000 exceeds 95%", file=sys.stderr)
    return total


PRIVATE_MODULES = {"dt_core", "dt_adapters", "dt_readers"}
ADAPTER = pathlib.Path("packages/shilu-adapter/src")
# These variable imports have bounded in-package names, parametrized fixtures
# or an explicit resolver check before loading a host plugin.
VARIABLE_IMPORTS = {
    "packages/shilu-parsers/src/shilu_parsers/__init__.py": "import_module('.' + _MODULES[name], __name__)",
    "packages/shilu-ui/src/shilu_ui/server.py": "importlib.import_module(mod_name)",
    "examples/test_examples.py": "importlib.import_module(name)",
}


def callable_name(expr):
    if isinstance(expr, ast.Name):
        return expr.id
    if isinstance(expr, ast.Attribute):
        return expr.attr
    if isinstance(expr, ast.Call) and getattr(expr.func, "id", None) == "getattr" and len(expr.args) >= 2:
        return getattr(expr.args[1], "value", None)
    return None


def check_imports(src, source):
    """Inspect imports without executing any code from the target file."""
    adapter = src.is_relative_to(ADAPTER)
    tree = ast.parse(source, filename=str(src))
    loaders = {"__import__", "import_module"}
    if adapter:
        loaders.update({"exec", "eval", "spec_from_file_location", "load_module"})
    aliases = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            aliases.extend((a.asname, a.name) for a in node.names if a.asname)
        elif isinstance(node, ast.Assign):
            aliases.extend((t.id, callable_name(node.value)) for t in node.targets if isinstance(t, ast.Name))
    # Resolve chains of imported or assigned aliases independent of traversal order.
    while new := {alias for alias, name in aliases if name in loaders} - loaders:
        loaders.update(new)

    def check(name, line, relative=False):
        root = name.lstrip(".").partition(".")[0]
        require(root not in PRIVATE_MODULES, f"{src}:{line} private import {root}")
        if adapter:
            require(root != "shilu_rightbrain", f"{src}:{line} adapter imports rightbrain")
            require(relative or root in sys.stdlib_module_names, f"{src}:{line} adapter dependency {root}")

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                check(alias.name, node.lineno)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                check(node.module, node.lineno, node.level > 0)
            else:
                for alias in node.names:
                    check(alias.name, node.lineno, True)
        elif isinstance(node, ast.Call) and callable_name(node.func) in loaders:
            require(not adapter, f"{src}:{node.lineno} dynamic loader in adapter")
            arg = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "name"), None)
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                check(arg.value, node.lineno)
            else:
                require(VARIABLE_IMPORTS.get(src.as_posix()) == ast.unparse(node),
                        f"{src}:{node.lineno} unverified dynamic import")


def main():
    report = {"crates": {}, "packages": {}}
    machine = "--json" in sys.argv

    def log(message):
        if not machine:
            print(message)

    tracked = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "*.py", "*.pyi"], cwd=ROOT
    )
    files = {pathlib.Path(name.decode()) for name in tracked.split(b"\0") if name}
    files.update(p.relative_to(ROOT) for p in (ROOT / ADAPTER).rglob("*.py"))
    for src in (ROOT / "crates").rglob("*"):
        if src.suffix in (".rs", ".sql"):
            lines = len(src.read_bytes().splitlines())
            require(lines <= 600, f"{src.relative_to(ROOT)} {lines}/600")
    python_sizes = {}
    for src in sorted(files):
        code = (ROOT / src).read_bytes()
        lines = len(code.splitlines())
        python_sizes[src] = lines
        require(lines <= 600, f"{src} {lines}/600")
        check_imports(src, code)
    report["imports"] = {"private": 0, "adapter_rightbrain": 0}
    log("PASS private_imports=0 adapter_rightbrain_imports=0")
    log(f"repository Python {len(python_sizes)} files, maximum {max(python_sizes.values())}/600")
    for name, limit in PYTHON_LIMITS.items():
        package = ROOT / "packages" / name
        if not package.exists() and name in ("shilu-collectors", "shilu-ui"):
            continue
        sizes = [len(src.read_bytes().splitlines()) for src in (package / "src").rglob("*.py")]
        require(0 < sum(sizes) <= limit and max(sizes) <= 600, f"{name} {sum(sizes)}/{limit}")
        report["packages"][name] = dict(lines=sum(sizes), limit=limit)
        log(f"{name} {sum(sizes)}/{limit}")

    meta = json.loads(cargo("metadata", "--offline", "--locked", "--format-version", "1", "--all-features"))
    packages = {p["id"]: p for p in meta["packages"]}
    members = set(meta["workspace_members"])
    require(sorted(packages[i]["name"] for i in members) == sorted(LIMITS), "5+1 members")
    graph = {n["id"]: n["dependencies"] for n in meta["resolve"]["nodes"]}
    counts = {}
    for i in sorted(members):
        package = packages[i]
        name = package["name"]
        root = ROOT / "crates" / name
        require(pathlib.Path(package["manifest_path"]) == root / "Cargo.toml", "private path")
        allowed = EDGES[name]
        direct = {d["name"] for d in package["dependencies"] if "path" in d}
        require(direct == allowed, f"{name} workspace edges {sorted(direct)}")
        if name == "shilu-host":
            require(
                all(
                    d["name"]
                    in allowed
                    | {"serde", "serde_json", "anyhow", "hex", "clap", "libc", "windows-sys", "sha2"}
                    for d in package["dependencies"]
                ),
                "host dependencies",
            )
        for dep in package["dependencies"]:
            if "path" in dep:
                require(
                    dep["name"] in allowed and pathlib.Path(dep["path"]) == ROOT / "crates" / dep["name"],
                    f"{name} -> {dep['name']}",
                )
        seen, todo = set(), [i]
        while todo:
            dep = todo.pop()
            if dep in seen:
                continue
            seen.add(dep)
            p = packages[dep]
            if dep != i:
                require(
                    (dep in members and p["name"] in allowed)
                    or (p["source"] or "").startswith("registry+"),
                    f"{name} -> {p['name']}",
                )
            if name == "shilu-host":
                require(
                    not re.search(r"sqlite|^ring$|winrt|ocr|socket|tokio|network", p["name"], re.I),
                    f"host dependency {p['name']}",
                )
            if name in ("shilu-core", "shilu-store") or name == "shilu-host":
                require(
                    not re.search(
                        r"http|reqwest|hyper|ureq|openai|llm|ollama|anthropic|curl", p["name"], re.I
                    ),
                    f"network/model dependency {p['name']}",
                )
            todo.extend(graph[dep])
        lines = 0
        for src in root.rglob("*"):
            if src.suffix not in (".rs", ".sql") or src.relative_to(root).parts[0] == "tests":
                continue
            code = src.read_text()
            require(
                not re.search(
                    r"/(?:Users|Volumes|home)/|CREATE\s+TABLE\s+(?:IF NOT EXISTS\s+)?projection_outbox",
                    code,
                    re.I,
                ),
                f"private or forbidden reference in {src.name}",
            )
            if name == "shilu-host":
                require(
                    not re.search(r"\b(?:ring|shilu_store|shilu_read|reqwest|hyper|ureq|std::net)::", code),
                    "host bypasses port",
                )
            if name in ("shilu", "shilu-host"):
                require("rusqlite" not in code and "sqlite3_" not in code, "host SQL access")
            if name == "shilu-read":
                require(not re.search(r"\bATTACH\b", code, re.I), "projection attaches another store")
            lines += len(code.splitlines())
        require(0 < lines <= LIMITS[name], name)
        counts[name] = lines
        report["crates"][name] = dict(lines=lines, limit=LIMITS[name])
        log(f"{name} {lines}/{LIMITS[name]}")
    total = production_total(counts)
    report["production"] = dict(lines=total, limit=20000)
    db = sqlite3.connect(":memory:")
    sql = (ROOT / "crates/shilu-store/src/schema.sql").read_bytes()
    require(
        hashlib.sha256(sql).hexdigest()
        == "38d6a2c63f6f68a5303a5628db38e155c00ecd53ccf7ba0843c978e02aac29f2",
        "schema 7 bytes",
    )
    db.executescript(sql.decode())
    schema = {r[1]: r[5] for r in db.execute("pragma table_list") if not r[1].startswith("sqlite_")}
    require(set(schema) == TABLES and all(schema.values()), "strict tables")
    for table in schema:
        require(
            all(c[1].lower() != "payload_json" for c in db.execute(f"pragma table_info({table})")),
            f"generic payload in {table}",
        )
    help_text = cargo("run", "--quiet", "--locked", "--offline", "-p", "shilu", "--", "--help")
    commands = set(re.findall(r"^  ([a-z][\w-]*)\s", help_text, re.M)) - {"help"}
    require(
        commands
        == set(
            "doctor init import clip locate resolve collect open remember forget verify index serve memo view export execute waterline onboard connect sync status uninstall".split()
        ),
        "CLI surface",
    )
    log(
        f"PASS production={total}/20000 strict_tables={len(schema)} commands={len(commands)} "
        f"({', '.join(sorted(commands))})"
    )
    report.update(strict_tables=len(schema), commands=len(commands), schema_sha256=hashlib.sha256(sql).hexdigest())
    if machine:
        print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
