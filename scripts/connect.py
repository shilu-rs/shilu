#!/usr/bin/env python3
"""Preview, apply, or check one Shilu stdio entry and its companion skill (Python 3.10+)."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

try:
    import tomllib
except ImportError:  # Python 3.10
    tomllib = None

HOSTS = (
    "codex",
    "workbuddy",
    "claude-code",
    "cursor",
    "claude-desktop",
    "windsurf",
    "opencode",
    "openclaw",
)
SKILL = Path("skills/shilu-memory/SKILL.md")
SOURCE = Path(__file__).resolve().parents[1] / SKILL


def host_paths(host, home):
    if host == "codex":
        return home / ".codex/config.toml", home / ".codex" / SKILL
    if host == "workbuddy":
        return home / ".workbuddy/mcp.json", home / ".workbuddy" / SKILL
    if host == "claude-code":
        return home / ".claude.json", home / ".claude" / SKILL
    if host == "cursor":
        return home / ".cursor/mcp.json", home / ".cursor" / SKILL
    if host == "opencode":
        return home / ".config/opencode/opencode.json", None
    if host == "windsurf":
        return home / ".codeium/windsurf/mcp_config.json", None
    if host == "claude-desktop":
        if sys.platform == "darwin":
            base = home / "Library/Application Support/Claude"
        elif os.name == "nt":
            appdata = os.environ.get("APPDATA")
            base = (Path(appdata) if appdata else home / "AppData/Roaming") / "Claude"
        else:
            xdg = os.environ.get("XDG_CONFIG_HOME")
            base = (Path(xdg) if xdg else home / ".config") / "Claude"
        return base / "claude_desktop_config.json", None
    raise ValueError(f"Unknown host: {host}")


def unique_object(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Duplicate JSON key")
    return result


def json_config(old, entry, host):
    key = "mcp" if host == "opencode" else "mcpServers"
    doc = json.loads(old, object_pairs_hook=unique_object) if old.strip() else {}
    if not isinstance(doc, dict) or not isinstance(doc.get(key, {}), dict):
        raise ValueError(f"Expected JSON objects for config and {key}")
    servers = doc.setdefault(key, {})
    if host == "opencode" and entry:
        entry = dict(type="local", command=[entry["command"], *entry["args"]], enabled=True)
    if entry is None:
        if "shilu" not in servers:
            return old
        del servers["shilu"]
        if not servers:
            del doc[key]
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


def read_entry(host, text):
    if not text.strip():
        return None
    if host == "codex":
        if tomllib:
            doc = tomllib.loads(text)
            servers = doc.get("mcp_servers")
            return servers.get("shilu") if isinstance(servers, dict) else None
        header = re.compile(r"""^\s*\[\s*(?:mcp_servers|"mcp_servers"|'mcp_servers')\s*\.
                               \s*(?:shilu|"shilu"|'shilu')\s*\]\s*$""", re.X)
        entry = {}
        inside = False
        for line in text.splitlines():
            if re.match(r"^\s*\[", line):
                inside = bool(header.match(line))
                continue
            if inside and "=" in line:
                k, v = line.split("=", 1)
                k = k.strip()
                if k in ("command", "args"):
                    entry[k] = json.loads(v.strip())
        return entry or None
    doc = json.loads(text, object_pairs_hook=unique_object)
    if host == "opencode":
        servers = doc.get("mcp") if isinstance(doc, dict) else None
        entry = servers.get("shilu") if isinstance(servers, dict) else None
        if not isinstance(entry, dict) or entry.get("type") != "local" or not entry.get("enabled", True):
            return None
        argv = entry.get("command")
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) for a in argv):
            return None
        return {"command": argv[0], "args": argv[1:]}
    servers = doc.get("mcpServers") if isinstance(doc, dict) else None
    return servers.get("shilu") if isinstance(servers, dict) else None


def flag_value(argv, flag):
    for i, item in enumerate(argv):
        if item == flag and i + 1 < len(argv):
            return argv[i + 1]
    return None


def atomic(path, data):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with tmp:
            tmp.write(data)
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def status(args):
    home = Path.home()
    config, skill = host_paths(args.host, home)
    failures = []
    entry = None
    if not config.is_file():
        print(f"FAIL config: {config} (not found)")
        failures.append("missing config")
    else:
        try:
            entry = read_entry(args.host, config.read_text(encoding="utf-8"))
        except (OSError, ValueError) as err:
            print(f"FAIL config: {config} ({err})")
            failures.append("unreadable config")
        else:
            if not isinstance(entry, dict) or not isinstance(entry.get("command"), str) or not isinstance(entry.get("args"), list):
                print(f"FAIL config: {config} (no shilu MCP entry)")
                failures.append("missing shilu entry")
            else:
                mode = "write-enabled" if "--allow-write" in entry["args"] else "read-only"
                allow = flag_value(entry["args"], "--allow") or "file,clip"
                print(f"PASS config: {config} (mode={mode}, allow={allow})")
                missing = {"chatgpt", "claude"} - set(allow.split(","))
                if missing:
                    print("INFO chat imports outside this grant:", ", ".join(sorted(missing)))

    if skill is None:
        print("INFO skill: n/a (MCP-only host)")
    elif not skill.is_file():
        print(f"FAIL skill: {skill} (missing)")
        failures.append("missing skill")
    else:
        template = SOURCE.read_bytes()
        if skill.read_bytes() == template:
            print(f"PASS skill: {skill}")
        else:
            print(f"WARN skill: {skill} (differs from bundled template)")

    command = entry["command"] if isinstance(entry, dict) and isinstance(entry.get("command"), str) else (
        shutil.which(args.shilu) or str(Path(args.shilu).expanduser().absolute())
    )
    bin_ok = False
    if not Path(command).is_file():
        print(f"FAIL binary: {command} (not found)")
        failures.append("missing binary")
    else:
        ver = subprocess.run([command, "--version"], capture_output=True, encoding="utf-8", timeout=10)
        if ver.returncode == 0:
            bin_ok = True
            print(f"PASS binary: {command} ({ver.stdout.strip()})")
        else:
            print(f"FAIL binary: {command} ({ver.stderr.strip() or f'exit {ver.returncode}'})")
            failures.append("binary error")

    argv = entry["args"] if isinstance(entry, dict) and isinstance(entry.get("args"), list) else []
    db = Path(flag_value(argv, "--db") or args.db).expanduser().absolute()
    trust = Path(flag_value(argv, "--trust") or args.trust).expanduser().absolute()
    store_ok = False
    if not db.is_file() or not trust.is_dir():
        print(f"FAIL store: db={db} trust={trust} (missing; initialize with --init --write)")
        failures.append("missing store")
    elif bin_ok:
        ver = subprocess.run(
            [command, "--db", str(db), "--trust", str(trust), "verify"],
            capture_output=True, encoding="utf-8", timeout=15,
        )
        out = ver.stdout.strip()
        if ver.returncode == 0 and out.startswith("PASS "):
            store_ok = True
            print(f"PASS store: {out}")
        else:
            print(f"FAIL store: {ver.stderr.strip() or out or f'exit {ver.returncode}'}")
            failures.append("verify failed")

    if bin_ok and store_ok and argv:
        calls = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                        "clientInfo": {"name": "shilu-status", "version": "1"}}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        ]
        payload = "".join(json.dumps(c) + "\n" for c in calls)
        proc = subprocess.run(
            [command, *argv], input=payload, capture_output=True, encoding="utf-8", timeout=15,
        )
        try:
            replies = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
            tools = sorted(t["name"] for t in replies[1]["result"]["tools"])
            if proc.returncode == 0 and len(replies) == 2 and replies[0].get("id") == 1:
                print(f"PASS mcp: stdio handshake ok ({', '.join(tools)})")
            else:
                raise ValueError(proc.stderr.strip() or f"exit {proc.returncode}")
        except (IndexError, KeyError, TypeError, ValueError) as err:
            print(f"FAIL mcp: {err}")
            failures.append("mcp handshake failed")
    else:
        print("SKIP mcp: fix config, binary, and store checks first")

    if failures:
        raise ValueError(
            f"Status check failed for {args.host}: {', '.join(failures)}. "
            f"Run with --host {args.host} --init --write to configure."
        )
    print(f"PASS status: {args.host} is connected and verified")


def server_args(args):
    db, trust = (Path(p).expanduser().absolute() for p in (args.db, args.trust))
    binary = shutil.which(args.shilu) or Path(args.shilu).expanduser()
    command = str(Path(binary).absolute())
    flags = ["--db", str(db), "--trust", str(trust)]
    argv = flags + ["--allow", args.allow, "serve", "--stdio"]
    if args.allow_write:
        argv.append("--allow-write")
    return db, trust, command, flags, argv


def connect(args):
    home = Path.home()
    config, skill = host_paths(args.host, home)
    for path in (config, skill):
        if path is not None and path.is_symlink():
            raise ValueError(f"Refusing to replace symlink {path}")
    db, trust, command, flags, argv = server_args(args)
    entry = None if args.uninstall else {"command": command, "args": argv}
    existed = config.exists()
    old = config.read_bytes() if existed else b""
    if args.host == "opencode" and config.with_suffix(".jsonc").exists():
        raise ValueError("Cannot safely merge opencode.jsonc")

    def update(old, entry):
        return toml_config(old, entry) if args.host == "codex" else json_config(old, entry, args.host)

    new = update(old.decode("utf-8"), entry).encode("utf-8")
    template = SOURCE.read_bytes() if skill is not None else None
    installed = skill.read_bytes() if (skill is not None and skill.exists()) else None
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
            key = {"codex": "mcp_servers", "opencode": "mcp"}.get(args.host, "mcpServers")
            print(f"Remove {key}.shilu")
        elif args.host == "codex":
            print(toml_config("", entry), end="")
        else:
            print(update("", entry), end="")
    else:
        print("Config unchanged:", config)
    change_skill = False
    if skill is None:
        print("Skill: n/a (MCP-only host)")
    else:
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
    if change_skill and skill is not None:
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
    parser.add_argument("--allow", default="file,clip,obsidian,session,decisions,chatgpt,claude")
    parser.add_argument("--allow-write", action="store_true", help="Enable MCP remember")
    parser.add_argument("--write", action="store_true", help="Apply the preview")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--init", action="store_true", help="Initialize a missing store")
    mode.add_argument("--uninstall", action="store_true")
    mode.add_argument("--status", action="store_true",
                      help="Verify host config, binary, store, and live MCP handshake")
    args = parser.parse_args()
    if args.list_hosts:
        for name in HOSTS:
            print(name, "snippet" if name == "openclaw" else "automatic")
        return
    if args.host == "openclaw":
        if args.write or args.uninstall or args.init:
            parser.error("OpenClaw is snippet-only. Initialize the store separately.")
        if args.status:
            parser.exit(1, "MANUAL OpenClaw (snippet only). Verify in OpenClaw Settings > MCP.\n")
        _, _, command, _, argv = server_args(args)
        print(json.dumps({"mcp": {"servers": {"shilu": dict(command=command, args=argv)}}}, indent=2))
        return
    print(f"Host {args.host} (automatic)")
    if args.status and args.write:
        parser.error("--status cannot be combined with --write")
    try:
        if args.status:
            status(args)
        else:
            connect(args)
    except (OSError, ValueError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as err:
        parser.exit(1, f"{err}\n")


if __name__ == "__main__":
    main()
