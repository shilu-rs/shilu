"""Exercise real extraction and digest checks with disposable offline releases."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import zipfile

SCRIPTS = Path(__file__).resolve().parent
RELEASE = "https://github.com/shilu-rs/shilu/releases/download/v0.3.3"
MIRROR = "https://mirror.invalid"
TARGETS = [
    ("Darwin", "arm64", "aarch64-apple-darwin"),
    ("Darwin", "x86_64", "x86_64-apple-darwin"),
    ("Linux", "x86_64", "x86_64-unknown-linux-gnu"),
    ("Linux", "aarch64", "aarch64-unknown-linux-gnu"),
    ("MINGW64_NT", "x86_64", "x86_64-pc-windows-msvc"),
]


HELPERS = ("scripts/connect.py", "scripts/import_sessions.py", "scripts/litmus_benchmark.py",
           "skills/shilu-memory/SKILL.md")
OPTIONAL_HELPERS = ("skills/shilu-setup/SKILL.md", "docs/SETUP.md")


def check(root, system, arch, target, binary, include_optional=True, checkout=False):
    name = f"shilu-v0.3.3-{target}"
    exe = "shilu.exe" if "windows" in target else "shilu"
    bundle_helpers = (*HELPERS, *OPTIONAL_HELPERS) if include_optional else HELPERS
    files = [(binary, exe), *((SCRIPTS.parent / file, file) for file in bundle_helpers)]
    if include_optional and not checkout:
        cli = root / "shilu-cli.pyz"
        subprocess.run([sys.executable, SCRIPTS / "package_cli.py", cli], check=True)
        files.append((cli, cli.name))
    if exe.endswith(".exe"):
        archive = root / (name + ".zip")
        with zipfile.ZipFile(archive, "w") as z:
            for src, path in files:
                z.write(src, f"{name}/{path}")
    else:
        archive = root / (name + ".tar.gz")
        with tarfile.open(archive, "w:gz", compresslevel=1) as t:
            for src, path in files:
                t.add(src, f"{name}/{path}")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (root / "SHA256SUMS.txt").write_text(f"{digest}  {archive.name}\n", encoding="ascii")
    env = dict(os.environ, SHILU_MIRROR=MIRROR, HOME=str(root), USERPROFILE=str(root),
               PATH=os.pathsep.join([str(root), str(Path(sys.executable).parent), os.environ["PATH"]]))
    env.pop("SHILU_BIN", None)
    if os.name == "nt":
        stub = root / "test.ps1"
        stub.write_text("""
$ErrorActionPreference = 'Stop'
if ([System.IO.Path]::GetFullPath((Get-Location).Path) -ne [System.IO.Path]::GetFullPath((Resolve-Path $env:USERPROFILE).Path)) { throw 'Isolated home required' }
function Invoke-WebRequest {
    param([switch]$UseBasicParsing, $Uri, $OutFile)
    Add-Content -LiteralPath requests -Value $Uri
    Copy-Item -LiteralPath (Split-Path $Uri -Leaf) -Destination $OutFile
}
if ($args.Count -gt 1) { & $args[0] --cn --with-cli } else { & $args[0] --cn }
""", encoding="ascii")
        cmd = ["pwsh", "-NoProfile", "-File", stub, SCRIPTS / "install.ps1"]
    else:
        for tool, body in {
            "uname": f'case "$1" in -s) echo {system} ;; -m) echo {arch} ;; esac',
            "curl": '''while [ "$1" != -o ]; do shift; done
echo "$3" >> requests
cp "${3##*/}" "$2"''',
        }.items():
            path = root / tool
            path.write_text("#!/bin/sh\nset -eu\n" + body + "\n")
            path.chmod(0o700)
        cmd = ["sh", SCRIPTS / "install.sh", "--cn"]
    if checkout:
        cmd.append("--with-cli")
    dest = root / ".local/bin" / exe
    for valid in (True, False):
        if not valid:
            archive.write_bytes(b"corrupt")
        p = subprocess.run(cmd, cwd=root, env=env, capture_output=True, timeout=30)
        assert (p.returncode == 0) == valid, p.stderr
        if not valid:
            assert b"SHA-256 mismatch" in p.stderr, p.stderr
        assert dest.read_bytes() == binary.read_bytes()
        share = root / ".local/share/shilu"
        for file in bundle_helpers:
            assert (share / file).read_bytes() == (SCRIPTS.parent / file).read_bytes()
        if not include_optional:
            for file in OPTIONAL_HELPERS:
                assert not (share / file).exists()
        if valid:
            assert b"Add to PATH" in p.stdout and b"--host codex --init --write" in p.stdout
            assert all(host in p.stdout for host in (b"workbuddy", b"claude-code", b"cursor"))
            if include_optional:
                launcher = dest.with_name("shilu-cli.cmd" if os.name == "nt" else "shilu-cli")
                demo = [launcher, "demo"]
                if exe != binary.name:
                    demo.extend(["--binary", dest])
                output = subprocess.check_output(demo, cwd=root, env=env, timeout=30)
                assert b"B decrypted 0 bytes" in output and b"unknown_after_erasure" in output
            connect = [sys.executable, share / "scripts/connect.py", "--host", "codex", "--write"]
            if exe != binary.name:  # Simulated Windows bundle on a POSIX runner
                connect.extend(["--shilu", dest])
            config = root / ".codex/config.toml"
            skill = root / ".codex/skills/shilu-memory/SKILL.md"
            db = root / ".shilu/canonical.db"
            subprocess.check_output([*connect, "--init"], cwd=root, env=env, timeout=30)
            assert db.exists() and "[mcp_servers.shilu]" in config.read_text(encoding="utf-8")
            assert skill.read_bytes() == (share / "skills/shilu-memory/SKILL.md").read_bytes()
            subprocess.check_output([*connect, "--uninstall"], cwd=root, env=env, timeout=30)
            assert db.exists() and not skill.exists() and not config.read_bytes()
        log = root / "requests"
        assert log.read_text().splitlines() == [f"{RELEASE}/SHA256SUMS.txt",
                                                f"{MIRROR}/{RELEASE}/{archive.name}"]
        log.unlink()


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Run Python without optimization to enable installer checks")
    subprocess.run(["cargo", "build", "--locked", "--offline", "-q", "-p", "shilu"],
                   cwd=SCRIPTS.parent, check=True)
    binary = Path(os.environ.get("CARGO_TARGET_DIR", SCRIPTS.parent / "target")) / "debug" / ("shilu.exe" if os.name == "nt" else "shilu")
    for args in TARGETS[-1:] if os.name == "nt" else TARGETS:
        with tempfile.TemporaryDirectory() as tmp:
            check(Path(tmp).resolve(), *args, binary, include_optional=True)
    with tempfile.TemporaryDirectory() as tmp:
        same_root = Path(tmp).resolve()
        target = TARGETS[-1] if os.name == "nt" else TARGETS[0]
        check(same_root, *target, binary, include_optional=True, checkout=True)
        check(same_root, *target, binary, include_optional=False)
    print("PASS packaged CLI demo, checkout CLI demo, installer archive layout, helpers, optional setup docs, stale downgrade cleanup, skill, PATH hint, init/uninstall, checksums and corrupt download rejection")
