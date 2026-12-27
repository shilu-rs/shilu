"""Plan and atomically install user-scoped, native stdio MCP configurations."""

from __future__ import annotations

import errno
import json
import os
import pathlib
import secrets
import stat
from contextlib import contextmanager
from dataclasses import dataclass

_PATHS = {
    "claude": ".claude.json",
    "codex": ".codex/config.toml",
    "cursor": ".cursor/mcp.json",
    "windsurf": ".codeium/windsurf/mcp_config.json",
    "opencode": ".config/opencode/opencode.json",
}
HOSTS = (*_PATHS, "openclaw")
_OLD_GRANTS = "file,clip,obsidian,session,decisions"
DEFAULT_GRANTS = _OLD_GRANTS + ",chatgpt,claude"
_TAIL = ["--allow", DEFAULT_GRANTS, "serve", "--stdio"]

# Remove only exact fields emitted by the old writer in the same config file.
_OLD_PREFIX = "Shilu recall policy: use the local MCP locate tool for memory evidence. Keep this block stable across turns."
_OLD_TAIL = "When hits are weak or a fact spans aliases or periods, run 2–3 parallel locate calls using keyword, alias, and time variants, then batch open the returned witnesses."


@dataclass
class WiringResult:
    host: str
    files: list[str]
    backups: list[str]
    mode: str = "automatic"
    snippet: dict | None = None


def _servers(config: dict, key: str) -> dict:
    if not isinstance(config, dict) or not isinstance(config.setdefault(key, {}), dict):
        raise ValueError(f"expected an object containing a {key} map")
    return config[key]


def _managed(args) -> bool:
    return (isinstance(args, list) and len(args) == 8 and all(isinstance(a, str) for a in args)
            and args[0] == "--db" and args[2] == "--trust" and args[4:] in (
                _TAIL, ["--allow", _OLD_GRANTS, "serve", "--stdio"]))


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def _json_config(host: str, raw: bytes | None, command: str, args: list[str]) -> bytes:
    data = json.loads(raw.decode(), object_pairs_hook=_unique_object) if raw is not None else {}
    local = host == "opencode"
    servers = _servers(data, "mcp" if local else "mcpServers")
    server = servers.get("shilu", {})
    if not isinstance(server, dict) or ("shilu" in servers and not server):
        raise ValueError("invalid shilu server")
    servers["shilu"] = server
    before = server.copy()
    if local:
        old = server.get("command")
        if server and (server.get("type") != "local" or "url" in server or "args" in server
                       or not isinstance(server.get("enabled", True), bool) or not isinstance(old, list)
                       or not old or not isinstance(old[0], str) or not _managed(old[1:])):
            raise ValueError("conflicting shilu server")
        server.update(type="local", command=[command, *args])
        server.setdefault("enabled", True)
    else:
        if server and (server.get("type", "stdio") != "stdio" or "url" in server
                       or not isinstance(server.get("command"), str) or not _managed(server.get("args"))):
            raise ValueError("conflicting shilu server")
        server.update(command=command, args=args)
        if host != "windsurf":
            server["type"] = "stdio"
    migrated = False
    if host == "cursor":
        if server.get("description") == _OLD_TAIL:
            del server["description"]
        for key, value in (("shiluPromptPrefix", _OLD_PREFIX), ("shiluRecallTail", _OLD_TAIL)):
            if data.get(key) == value:
                del data[key]
                migrated = True
    # Also reject non-finite numbers accepted by Python's permissive JSON reader.
    encoded = (json.dumps(data, ensure_ascii=False, allow_nan=False, indent=2) + "\n").encode()
    if raw is not None and server == before and not migrated:
        return raw
    return encoded


def _toml_lines(command, args, *, legacy=False):
    def quote(value):
        return json.dumps(value, ensure_ascii=legacy).replace("\x7f", "\\u007f")

    return f'[mcp_servers.shilu]\ncommand = {quote(command)}\nargs = {quote(args)}\n'


def _toml_config(raw: bytes | None, command: str, args: list[str]) -> bytes:
    try:
        import tomllib
    except ImportError:  # Python 3.10
        try:
            import tomli as tomllib
        except ImportError:
            raise ValueError("Codex configuration requires Python 3.11+ or tomli") from None

    # Keep comments, unrelated tables, dotted keys and line endings intact.
    text = (raw or b"").decode()
    data = tomllib.loads(text)
    servers = _servers(data, "mcp_servers")
    desired = _toml_lines(command, args)
    if "shilu" not in servers:
        text += ("\n" if text else "") + desired
        servers["shilu"] = {"command": command, "args": args}
    else:
        old = servers["shilu"]
        if (not isinstance(old, dict) or "url" in old or not isinstance(old.get("command"), str)
                or not _managed(old.get("args"))):
            raise ValueError("conflicting shilu server")
        if old["command"] != command or old["args"] != args:
            # Only rewrite a stanza we can identify unambiguously. Never guess
            # table boundaries from comments, quoted keys or multiline strings.
            for legacy in (False, True):
                block = _toml_lines(old["command"], old["args"], legacy=legacy)
                if text.count(block) == 1:
                    text = text.replace(block, desired)
                    break
            else:
                raise ValueError("cannot safely replace custom shilu table")
            old.update(command=command, args=args)
    if data.get("shilu") == {"prompt_prefix": _OLD_PREFIX, "recall_tail": _OLD_TAIL}:
        block = f"[shilu]\nprompt_prefix = {json.dumps(_OLD_PREFIX)}\nrecall_tail = {json.dumps(_OLD_TAIL)}\n"
        if text.count(block) != 1:
            raise ValueError("ambiguous legacy shilu table")
        text = text.replace(block, "")
        del data["shilu"]
    if tomllib.loads(text) != data:
        raise ValueError("unsafe TOML update")
    return text.encode()


@contextmanager
def _parent(path: pathlib.Path, *, create: bool):
    """Pin the directory while reading, staging and replacing files on POSIX."""
    parent = path.parent
    if os.name == "nt":
        for directory in (*reversed(parent.parents), parent):
            if create:
                directory.mkdir(exist_ok=True)
            info = directory.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ValueError(f"unsafe directory: {directory}")
        yield None, str(path)
        return

    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(parent.anchor, flags)
    try:
        for name in parent.parts[1:]:
            try:
                child = os.open(name, flags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(name, 0o700, dir_fd=fd)
                child = os.open(name, flags, dir_fd=fd)
            except OSError as error:
                if error.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise ValueError(f"unsafe directory for {path}") from None
                raise
            os.close(fd)
            fd = child
        yield fd, path.name
    finally:
        os.close(fd)


def _file_info(fd: int | None, name: str) -> os.stat_result | None:
    try:
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise ValueError(f"unsafe config file: {name}")
    return info


def _read(fd: int | None, name: str) -> bytes | None:
    info = _file_info(fd, name)
    if info is None:
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not os.path.samestat(info, opened) or opened.st_nlink != 1:
            raise ValueError(f"config changed while opening: {name}")
        return stream.read()


def _exclusive(fd: int | None, name: str, content: bytes) -> None:
    handle = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
    try:
        with os.fdopen(handle, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        os.unlink(name, dir_fd=fd)
        raise


def _install(path: pathlib.Path, original: bytes | None, updated: bytes) -> list[str]:
    with _parent(path, create=True) as (fd, name):
        nonce = secrets.token_hex(12)
        temp = f"{name}.tmp.{nonce}"
        backup = f"{name}.bak.{nonce}"
        _exclusive(fd, temp, updated)
        try:
            if original is None:
                # Publish without overwriting a file created after preflight.
                os.link(temp, name, src_dir_fd=fd, dst_dir_fd=fd)
                return []
            _exclusive(fd, backup, original)
            if _read(fd, name) != original:
                raise ValueError(f"config changed during update: {path}")
            os.replace(temp, name, src_dir_fd=fd, dst_dir_fd=fd)
            return [str(path.with_name(os.path.basename(backup)))]
        finally:
            try:
                os.unlink(temp, dir_fd=fd)
            except FileNotFoundError:
                pass


def wire_hosts(home: pathlib.Path, hosts: list[str], binary: str, db: pathlib.Path,
               trust: pathlib.Path, *, dry_run: bool = False) -> list[WiringResult]:
    """Validate the whole request first. Each changed file is published atomically."""
    hosts = ["claude" if h == "claude-code" else h for h in hosts]
    unknown = sorted(set(hosts) - set(HOSTS))
    if unknown:
        raise ValueError(f"unknown hosts: {', '.join(unknown)}")
    if not home.is_absolute() or ".." in home.parts:
        raise ValueError("expected an absolute home without traversal")
    if not isinstance(binary, str) or not binary.strip():
        raise ValueError("expected a binary path")
    # Host-side variable or file expansion would change these literal argv values.
    paths = (os.path.abspath(binary), os.path.abspath(db), os.path.abspath(trust))
    if any(ord(c) < 32 for value in paths for c in value) or any(
        token in value for value in paths for token in ("${", "{env:", "{file:")
    ):
        raise ValueError("invalid MCP command or path")
    command, database, trust_path = paths
    args = ["--db", database, "--trust", trust_path, *_TAIL]
    plans = []
    for host in dict.fromkeys(hosts):
        if host == "openclaw":
            plans.append((host, None, None, None))
            continue
        path = home / _PATHS[host]
        if str(path) in paths:
            raise ValueError(f"config overlaps a Shilu path: {path}")
        try:
            with _parent(path, create=False) as (fd, name):
                if host == "opencode" and _file_info(fd, name + "c") is not None:
                    raise ValueError("cannot safely merge an existing opencode.jsonc")
                original = _read(fd, name)
        except FileNotFoundError:
            original = None
        try:
            if host == "codex":
                updated = _toml_config(original, command, args)
            else:
                updated = _json_config(host, original, command, args)
        except ValueError as error:
            raise ValueError(f"cannot update {path}: {error}") from None
        plans.append((host, path, original, updated))

    results = []
    for host, path, original, updated in plans:
        if host == "openclaw":
            entry = {"command": command, "args": args}
            results.append(WiringResult(host, [], [], "snippet", {"mcp": {"servers": {"shilu": entry}}}))
            continue
        backups = []
        if not dry_run and original != updated:
            backups = _install(path, original, updated)
        results.append(WiringResult(host, [str(path)], backups))
    return results


def wire_stop(path,host,*,cli,binary,db,trust,workspace,grants,transcripts=None,dry_run=True):
    """Merge a Stop registration into an explicit host file. Never auto-enable."""
    import shlex
    import subprocess

    if host not in ("agy","codex","claude") or not grants or isinstance(grants,str):
        raise ValueError("invalid hook grant")
    targets=[path,cli,binary,db,trust,workspace]+([transcripts] if transcripts else [])
    if any(not pathlib.Path(p).is_absolute() or ".." in pathlib.Path(p).parts for p in targets):
        raise ValueError("absolute hook paths required")
    if path in targets[1:]:
        raise ValueError("overlapping hook paths")
    argv=[str(cli),"hook","stop","--host",host,"--binary",str(binary),"--db",str(db),
          "--trust",str(trust),"--workspace",str(workspace),"--allow",",".join(grants)]
    if transcripts:
        argv.extend(["--transcripts",str(transcripts)])
    if any(not value or any(ord(c)<32 or c in "$%!`&|;<>" for c in value) for value in argv):
        raise ValueError("unsafe hook argument")
    command=subprocess.list2cmdline(argv) if os.name=="nt" else shlex.join(argv)
    try:
        with _parent(path,create=False) as (fd,name):
            original=_read(fd,name)
    except FileNotFoundError:
        original=None
    data=json.loads(original,object_pairs_hook=_unique_object) if original is not None else {}
    group=_servers(data,"shilu" if host=="agy" else "hooks")
    hooks=group.setdefault("Stop",[])
    if not isinstance(hooks,list):
        raise ValueError("invalid Stop configuration")
    hook=dict(type="command",command=command,timeout=3)
    entry=hook if host=="agy" else dict(hooks=[hook])
    if entry not in hooks:
        hooks.append(entry)
        if not dry_run:
            _install(path,original,(json.dumps(data,indent=2)+"\n").encode())
    return data
