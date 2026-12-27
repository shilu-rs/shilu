import json
import os
import pathlib
import subprocess
import sys

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).parents[1] / "src"))

from shilu_cli import host_wiring
from shilu_cli.host_wiring import wire_hosts
from shilu_cli.importers import _frontmatter, clean_text
from shilu_cli.ui import serve


def test_clean_text_and_frontmatter():
    assert "secret" not in clean_text("x <private>secret</private> api_key=secret")
    meta, body = _frontmatter("---\ntags: [a, b]\ndate: today\n---\nbody")
    assert meta["tags"] == ["a", "b"]
    assert body == "body"


HOST_FILES = {
    "claude": ".claude.json",
    "codex": ".codex/config.toml",
    "cursor": ".cursor/mcp.json",
    "opencode": ".config/opencode/opencode.json",
}


def wire(home, *hosts, binary='/tools/测试 "📝"/shilu', dry_run=False):
    return wire_hosts(home, list(hosts or HOST_FILES), binary, home / "db", home / "trust", dry_run=dry_run)


def test_native_host_schemas_and_idempotence(tmp_path):
    home = tmp_path / "home"
    paths = [home / name for name in HOST_FILES.values()]
    preview = wire(home, dry_run=True)
    assert not home.exists()
    assert [r.files for r in preview] == [[str(p)] for p in paths]
    assert wire(home) == preview
    binary = '/tools/测试 "📝"/shilu'
    args = ["--db", str(home / "db"), "--trust", str(home / "trust"),
            "--allow", "file,clip,obsidian,session,decisions,chatgpt,claude", "serve", "--stdio"]
    stdio = {"command": binary, "args": args}
    claude, codex, cursor, opencode = paths
    for path in (claude, cursor):
        assert json.loads(path.read_bytes()) == {"mcpServers": {"shilu": {"type": "stdio", **stdio}}}
    assert tomllib.loads(codex.read_text()) == {"mcp_servers": {"shilu": stdio}}
    assert json.loads(opencode.read_bytes()) == {
        "mcp": {"shilu": {"type": "local", "command": [binary, *args], "enabled": True}}
    }
    before = [p.stat().st_ino for p in paths]
    assert wire(home) == preview
    assert [p.stat().st_ino for p in paths] == before
    assert {p for p in home.rglob("*") if p.is_file()} == set(paths)


@pytest.mark.parametrize("host", HOST_FILES)
def test_preserve_and_rewire(tmp_path, host):
    path = tmp_path / HOST_FILES[host]
    path.parent.mkdir(parents=True, exist_ok=True)
    key = "mcp" if host == "opencode" else "mcpServers"
    if host == "codex":
        original = b'# [mcp_servers.shilu]\r\nmodel = "keep"\r\n[mcp_servers.other]\r\ncommand = "keep"'
    else:
        other = {"type": "local", "command": ["keep"]} if host == "opencode" else {"command": "keep"}
        original = json.dumps({"model": "keep", key: {"other": other}}).encode()
    path.write_bytes(original)
    wire(tmp_path, host, dry_run=True)
    assert path.read_bytes() == original and not list(tmp_path.rglob("*.bak.*"))
    for binary in ("/first/shilu", "/second/shilu"):
        result, = wire(tmp_path, host, binary=binary)
        backup, = map(pathlib.Path, result.backups)
        assert backup.read_bytes() == original
        original = path.read_bytes()
        if host == "codex":
            assert original.startswith(b'# [mcp_servers.shilu]\r\nmodel = "keep"\r\n')
            servers = tomllib.loads(original.decode())["mcp_servers"]
            assert servers["other"]["command"] == "keep"
        else:
            assert json.loads(original)["model"] == "keep"
            servers = json.loads(original)[key]
            assert servers["other"] == other
        command = servers["shilu"]["command"]
        assert (command[0] if host == "opencode" else command) == binary
    assert len(list(tmp_path.rglob("*.bak.*"))) == 2


@pytest.mark.parametrize(("host", "bad"), [
    ("cursor", b'{"mcpServers": null}'),
    ("cursor", b'{"mcpServers": {"shilu": {}}}'),
    ("cursor", b'\xff'),
    ("cursor", b'{"mcpServers": {"shilu": {"url":"other"}}}'),
    ("cursor", b'{"x": 1, "x": 2}'),
    ("opencode", b'{"mcp": []}'),
    ("opencode", b'{"bad": NaN}'),
    ("opencode", b'['),
    ("opencode", b'42'),
    ("codex", b'[broken'),
    ("codex", b'mcp_servers = "keep"'),
    ("codex", b'[mcp_servers.shilu]\ncommand = "other"'),
])
def test_invalid_config_aborts_all_hosts_before_writing(tmp_path, host, bad):
    path = tmp_path / HOST_FILES[host]
    path.parent.mkdir(parents=True)
    path.write_bytes(bad)
    for dry_run in (True, False):
        with pytest.raises(ValueError):
            wire(tmp_path, "claude", host, dry_run=dry_run)
    assert path.read_bytes() == bad
    assert {p for p in tmp_path.rglob("*") if p.is_file()} == {path}


@pytest.mark.parametrize("kind", ["home", "parent", "file", "dangling", "hardlink", "directory"])
def test_unsafe_host_paths(tmp_path, kind):
    outside = tmp_path / "outside"
    outside.mkdir()
    target = outside / "mcp.json"
    if kind != "dangling":
        target.write_bytes(b"{}")
    home = tmp_path / "home"
    config = home / HOST_FILES["cursor"]
    if kind == "home":
        home.symlink_to(outside, target_is_directory=True)
    elif kind == "parent":
        home.mkdir()
        config.parent.symlink_to(outside, target_is_directory=True)
    else:
        config.parent.mkdir(parents=True)
        if kind == "directory":
            config.mkdir()
        elif kind == "hardlink":
            config.hardlink_to(target)
        else:
            config.symlink_to(target)
    with pytest.raises(ValueError):
        wire(home, "cursor")
    assert not list(tmp_path.rglob("*.bak.*"))
    assert not (outside / ".cursor").exists()
    if kind == "dangling":
        assert not target.exists()
    else:
        assert target.read_bytes() == b"{}"


@pytest.mark.parametrize("binary", ["", " ", "/tools/\nshilu", "/tools/\0shilu", "{file:other}"])
def test_invalid_binary(tmp_path, binary):
    with pytest.raises(ValueError):
        wire(tmp_path, binary=binary)
    assert not list(tmp_path.iterdir())


def test_conflicting_paths_are_not_overwritten(tmp_path):
    with pytest.raises(ValueError):
        wire(tmp_path, "cursor", "unknown")
    with pytest.raises(ValueError):
        wire(tmp_path / ".." / "other", "cursor")
    with pytest.raises(ValueError):
        wire(tmp_path, binary=str(tmp_path / HOST_FILES["cursor"]))
    assert not list(tmp_path.iterdir())
    jsonc = tmp_path / (HOST_FILES["opencode"] + "c")
    jsonc.parent.mkdir(parents=True)
    jsonc.write_text("// existing settings\n{}")
    with pytest.raises(ValueError):
        wire(tmp_path)
    assert {p for p in tmp_path.rglob("*") if p.is_file()} == {jsonc}


def test_migrate_only_generated_fields(tmp_path):
    cursor = tmp_path / HOST_FILES["cursor"]
    codex = tmp_path / HOST_FILES["codex"]
    wire(tmp_path, "codex", "cursor", binary="/bin/shilu")
    prefix, tail = host_wiring._OLD_PREFIX, host_wiring._OLD_TAIL
    data = json.loads(cursor.read_bytes())
    entry = data["mcpServers"]["shilu"]
    del entry["type"]
    entry.update(description=tail, env={"X": "keep"})
    data.update(shiluPromptPrefix=prefix, shiluRecallTail=tail)
    cursor.write_text(json.dumps(data))
    codex.write_text(codex.read_text() + f'\n[shilu]\nprompt_prefix = {json.dumps(prefix)}\n'
                     f'recall_tail = {json.dumps(tail)}\n[other]\nvalue = "keep"\n')
    wire(tmp_path, "codex", "cursor", binary="/bin/shilu")
    migrated = json.loads(cursor.read_bytes())
    assert set(migrated) == {"mcpServers"}
    assert migrated["mcpServers"]["shilu"]["env"] == {"X": "keep"}
    assert "description" not in migrated["mcpServers"]["shilu"]
    assert set(tomllib.loads(codex.read_text())) == {"mcp_servers", "other"}


def test_failed_atomic_replace_leaves_original_and_no_temp_files(tmp_path, monkeypatch):
    config = tmp_path / HOST_FILES["claude"]
    config.write_bytes(b"{}")

    def fail(*args, **kwargs):
        raise OSError("interrupted")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError, match="interrupted"):
        wire(tmp_path, "claude")
    assert config.read_bytes() == b"{}"
    assert not list(tmp_path.glob("*.tmp.*"))


def test_backup_collision_never_follows_a_symlink(tmp_path, monkeypatch):
    config = tmp_path / HOST_FILES["claude"]
    config.write_bytes(b"{}")
    outside = tmp_path / "unrelated"
    outside.write_bytes(b"keep")
    backup = config.with_name(config.name + ".bak.collision")
    backup.symlink_to(outside)
    monkeypatch.setattr(host_wiring.secrets, "token_hex", lambda size: "collision")
    with pytest.raises(FileExistsError):
        wire(tmp_path, "claude")
    assert backup.is_symlink() and outside.read_bytes() == b"keep"
    assert config.read_bytes() == b"{}"
    assert not list(tmp_path.glob("*.tmp.*"))


def test_new_file_cannot_clobber_concurrent_creation(tmp_path, monkeypatch):
    config = tmp_path / HOST_FILES["claude"]
    install = host_wiring._install

    def concurrent_creation(*args):
        config.write_bytes(b'{"new":true}')
        return install(*args)

    monkeypatch.setattr(host_wiring, "_install", concurrent_creation)
    with pytest.raises(FileExistsError):
        wire(tmp_path, "claude")
    assert config.read_bytes() == b'{"new":true}'
    assert not list(tmp_path.glob("*.tmp.*"))


def test_intervening_host_edit_is_preserved(tmp_path, monkeypatch):
    config = tmp_path / HOST_FILES["claude"]
    config.write_bytes(b"{}")
    install = host_wiring._install

    def concurrent_edit(*args):
        config.write_bytes(b'{"new":true}')
        return install(*args)

    monkeypatch.setattr(host_wiring, "_install", concurrent_edit)
    with pytest.raises(ValueError, match="changed"):
        wire(tmp_path, "claude")
    assert config.read_bytes() == b'{"new":true}'
    assert not list(tmp_path.glob("*.tmp.*"))


@pytest.mark.skipif("SHILU_TEST_BINARY" not in os.environ, reason="needs a synthetic test binary")
def test_generated_stdio_command_serves_read_only_mcp(tmp_path):
    binary = os.environ["SHILU_TEST_BINARY"]
    wire(tmp_path, binary=binary)
    command = json.loads((tmp_path / HOST_FILES["opencode"]).read_bytes())["mcp"]["shilu"]["command"]
    for host in ("claude", "cursor", "codex"):
        text = (tmp_path / HOST_FILES[host]).read_text()
        if host == "codex":
            server = tomllib.loads(text)["mcp_servers"]["shilu"]
        else:
            server = json.loads(text)["mcpServers"]["shilu"]
        assert [server["command"], *server["args"]] == command
    env = {"PATH": os.defpath, "HOME": str(tmp_path)}
    subprocess.run([*command[:-2], "init"], env=env, capture_output=True, timeout=10, check=True)
    requests = "".join(json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": {}}) + "\n"
                       for i, method in enumerate(("initialize", "tools/list"), 1))
    result = subprocess.run(command, input=requests, text=True, env=env, capture_output=True,
                            timeout=10, check=True)
    init, tools = [json.loads(line)["result"] for line in result.stdout.splitlines()]
    assert init["serverInfo"]["name"] == "shilu"
    assert {tool["name"] for tool in tools["tools"]} == {"locate", "resolve", "collect", "open"}


def test_ui_rejects_non_loopback(tmp_path):
    try:
        serve("/bin/shilu", tmp_path / "db", tmp_path / "trust", host="0.0.0.0", namespaces=("public",))
    except ValueError:
        pass
    else:
        raise AssertionError("non-loopback bind was accepted")
