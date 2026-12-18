#!/usr/bin/env python3
"""Preview or apply one Shilu stdio entry and its companion skill (Python 3.10+)."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

try:
    import tomllib
except ImportError:  # Python 3.10
    tomllib = None

HOSTS = {
    "codex": (".codex/config.toml", ".codex"),
    "workbuddy": (".workbuddy/mcp.json", ".workbuddy"),
    "claude-code": (".claude.json", ".claude"),
    "cursor": (".cursor/mcp.json", ".cursor"),
}
SKILL = Path("skills/shilu-memory/SKILL.md")
SOURCE = Path(__file__).resolve().parents[1] / SKILL


def unique_object(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Duplicate JSON key")
    return result


def json_config(old, entry):
    doc = json.loads(old, object_pairs_hook=unique_object) if old.strip() else {}
    if not isinstance(doc, dict) or not isinstance(doc.get("mcpServers", {}), dict):
        raise ValueError("Expected JSON objects for config and mcpServers")
    servers = doc.setdefault("mcpServers", {})
    if entry is None:
        if "shilu" not in servers:
            return old
        del servers["shilu"]
        if not servers:
            del doc["mcpServers"]
    elif servers.get("shilu") == entry:
        return old
    else:
        servers["shilu"] = entry
    return json.dumps(doc, ensure_ascii=False, indent=2, allow_nan=False) + "\n"


def toml_config(old, entry):
    # Keep unrelated tables byte-for-byte. Decline ambiguous edits on 3.10.
    if tomllib is None and ('"""' in old or "'''" in old):
        raise ValueError("Cannot safely edit multiline TOML strings")
    header = re.compile(r"""^\s*\[\s*(?:mcp_servers|"mcp_servers"|'mcp_servers')\s*\.
                           \s*(?:shilu|"shilu"|'shilu')\s*(?:\.|\])""", re.X)
    kept = []
    skip = False
    for line in old.splitlines(keepends=True):
        if re.match(r"^\s*\[", line):
            skip = bool(header.match(line))
        if not skip:
            kept.append(line)
    new = "".join(kept)
    if entry is not None:
        if new and not new.endswith("\n"):
            new += "\n"
        new += "[mcp_servers.shilu]\n"
        for key, value in entry.items():
            new += f"{key} = {json.dumps(value, ensure_ascii=False)}\n"
    if tomllib:
        expected = tomllib.loads(old)
        servers = expected.setdefault("mcp_servers", {})
        if not isinstance(servers, dict):
            raise ValueError("Expected mcp_servers to be a table")
        if entry is None:
            servers.pop("shilu", None)
        else:
            servers["shilu"] = entry
        actual = tomllib.loads(new)
        actual.setdefault("mcp_servers", {})
        if actual != expected:
            raise ValueError("Unsupported TOML layout, refusing to change other settings")
    elif re.search(r"(?m)^\s*(?:mcp_servers\s*[.=]|shilu\s*=|\[\[\s*mcp_servers)", new):
        raise ValueError("Use Python 3.11+ for nonstandard TOML layouts")
    return new


def atomic(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with tmp:
            tmp.write(data)
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def connect(args):
    home = Path.home()
    config_name, base = HOSTS[args.host]
    config, skill = home / config_name, home / base / SKILL
    for path in (config, skill):
        if path.is_symlink():
            raise ValueError(f"Refusing to replace symlink {path}")
    db, trust = (Path(p).expanduser().absolute() for p in (args.db, args.trust))
    binary = shutil.which(args.shilu) or Path(args.shilu).expanduser()
    command = str(Path(binary).absolute())
    flags = ["--db", str(db), "--trust", str(trust)]
    argv = flags + ["--allow", args.allow, "serve", "--stdio"]
    if args.allow_write:
        argv.append("--allow-write")
    entry = None if args.uninstall else {"command": command, "args": argv}
    existed = config.exists()
    old = config.read_bytes() if existed else b""
    update = toml_config if args.host == "codex" else json_config
    new = update(old.decode("utf-8"), entry).encode("utf-8")
    installed = skill.read_bytes() if skill.exists() else None
    template = SOURCE.read_bytes()
    if installed is not None and installed != template:
        raise ValueError(f"Refusing to overwrite or remove a different skill at {skill}")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup = config.with_name(f"{config.name}.{stamp}.bak")
    init = args.init and not db.exists()
    print("Apply" if args.write else "Preview only (pass --write to apply)")
    if init:
        print("Initialize:", json.dumps([command, *flags, "init"]))
    if old != new:
        if existed:
            print("Backup:", backup)
        # Formatting a JSON file can change every line. Never echo unrelated secrets.
        print("Config:", config)
        if entry is None:
            print("Remove mcp_servers.shilu" if args.host == "codex" else "Remove mcpServers.shilu")
        elif args.host == "codex":
            print(toml_config("", entry), end="")
        else:
            print(json_config("", entry), end="")
    else:
        print("Config unchanged:", config)
    change_skill = installed is not None if args.uninstall else installed is None
    if change_skill:
        print("Remove" if args.uninstall else f"Copy {SOURCE} to", skill)
    if not args.write:
        return
    if init:
        for parent in (db.parent, trust.parent):
            parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        subprocess.run([command, *flags, "init"], check=True)
    if old != new:
        if config.exists() != existed or (existed and config.read_bytes() != old):
            raise ValueError("Config changed during installation")
        if existed:
            with open(backup, "xb", opener=lambda p, f: os.open(p, f, 0o600)) as out:
                out.write(old)
        atomic(config, new)
    if change_skill:
        if args.uninstall:
            skill.unlink()
        else:
            atomic(skill, template)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    host = parser.add_mutually_exclusive_group(required=True)
    host.add_argument("--host", choices=HOSTS)
    host.add_argument("--list-hosts", action="store_true")
    parser.add_argument("--db", default="~/.shilu/canonical.db")
    parser.add_argument("--trust", default="~/.shilu/trust")
    fallback = "~/.local/bin/shilu.exe" if os.name == "nt" else "~/.local/bin/shilu"
    installed = Path(fallback).expanduser()
    parser.add_argument("--shilu", default=str(installed) if installed.is_file()
                        else shutil.which("shilu") or fallback)
    parser.add_argument("--allow", default="file,clip")
    parser.add_argument("--allow-write", action="store_true", help="Enable MCP remember")
    parser.add_argument("--write", action="store_true", help="Apply the preview")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--init", action="store_true", help="Initialize a missing store")
    mode.add_argument("--uninstall", action="store_true")
    args = parser.parse_args()
    if args.list_hosts:
        print(*HOSTS, sep="\n")
        return
    try:
        connect(args)
    except (OSError, ValueError, subprocess.CalledProcessError) as err:
        parser.exit(1, f"{err}\n")


if __name__ == "__main__":
    main()
