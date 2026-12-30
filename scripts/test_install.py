"""Exercise real extraction and digest checks with disposable offline releases."""
import hashlib
import os
import platform
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
import tomllib

SCRIPTS = Path(__file__).resolve().parent
TAG = "v" + tomllib.loads((SCRIPTS.parent / "Cargo.toml").read_text())["workspace"]["package"]["version"]
RELEASE = "https://github.com/shilu-rs/shilu/releases/download"
MIRROR = "https://mirror.invalid"
TARGETS = [
    ("Darwin", "arm64", "aarch64-apple-darwin"),
    ("Darwin", "x86_64", "x86_64-apple-darwin"),
    ("Linux", "x86_64", "x86_64-unknown-linux-musl"),
    ("Linux", "aarch64", "aarch64-unknown-linux-musl"),
    ("MINGW64_NT", "x86_64", "x86_64-pc-windows-msvc"),
    ("MINGW64_NT", "aarch64", "aarch64-pc-windows-msvc"),
]


HELPERS = ("docs/SETUP.md", "docs/recipes/G5_GATEHOOKS.md",
           "skills/shilu-memory/SKILL.md", "skills/shilu-setup/SKILL.md")


def check_python_preflight(cmd, root, env):
    # Deliberately omit python3 from PATH. Only tag validation should run first.
    isolated = root / "preflight"
    isolated.mkdir()
    if os.name != "nt":
        (isolated / "grep").symlink_to(shutil.which("grep"))
        cmd = [shutil.which("sh"), *cmd[1:]]
    for version in ("unavailable", "3.9.6"):
        probe = env.copy()
        if os.name == "nt":
            probe["TEST_PYTHON"] = version
        else:
            probe["PATH"] = str(isolated)
            if version == "3.9.6":
                stub = isolated / "python3"
                stub.write_text('#!/bin/sh\n[ "$1" = -c ] || exit 2\necho 3.9.6\nexit 1\n')
                stub.chmod(0o700)
        result = subprocess.run(cmd, cwd=root, env=probe, capture_output=True, timeout=10)
        output = result.stdout + result.stderr
        assert result.returncode and not (root / "requests").exists(), output
        for expected in (b"WARNING", version.encode(), b"no Python dependency",
                         b"shilu-cli requires Python 3.11+", b"without --with-cli", b"uv"):
            assert expected in output, output


def check(root, system, arch, target, binary, include_optional=False, release_archive=None, latest=False, tag=TAG):
    name = f"shilu-{tag}-{target}"
    release = f"{RELEASE}/{tag}"
    exe = "shilu.exe" if "windows" in target else "shilu"
    files = [(binary, exe), (SCRIPTS.parent / "LICENSE", "LICENSE"),
             *((SCRIPTS.parent / file, file) for file in HELPERS)]
    if include_optional:
        cli = root / "shilu-cli.pyz"
        subprocess.run([sys.executable, SCRIPTS / "package_cli.py", cli], check=True)
    if release_archive:
        # Check actual release contents before the installer runs. Never fill
        # a missing member from the source checkout or a prior installation.
        unpack = root / "readback"
        shutil.unpack_archive(release_archive, unpack)
        assert {f.relative_to(unpack / name).as_posix() for f in (unpack / name).rglob("*") if f.is_file()} == {
            exe, "LICENSE", "README.md", "README.zh-CN.md", "SECURITY.md", "LICENSING_FAQ.md",
            "manifest.json", *HELPERS}
        for file in HELPERS:
            assert (unpack / name / file).read_bytes() == (SCRIPTS.parent / file).read_bytes(), file
        archive = root / release_archive.name
        archive.write_bytes(release_archive.read_bytes())
    elif exe.endswith(".exe"):
        archive = root / (name + ".zip")
        with zipfile.ZipFile(archive, "w", strict_timestamps=False) as z:
            for src, path in files:
                z.write(src, f"{name}/{path}")
    else:
        archive = root / (name + ".tar.gz")
        with tarfile.open(archive, "w:gz", compresslevel=1) as t:
            for src, path in files:
                t.add(src, f"{name}/{path}")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    sums = f"{digest}  {archive.name}\n"
    if include_optional:
        sums += f"{hashlib.sha256(cli.read_bytes()).hexdigest()}  {cli.name}\n"
    (root / "SHA256SUMS.txt").write_text(sums, encoding="ascii")
    env = dict(os.environ, TEST_TAG=tag, SHILU_MIRROR=MIRROR if latest else "https://unused.invalid", HOME=str(root), USERPROFILE=str(root),
               PATH=os.pathsep.join([str(root), str(Path(sys.executable).parent), os.environ["PATH"]]))
    for key in ("SHILU_BIN", "CODEX_HOME", "CLAUDE_CONFIG_DIR", "TEST_PYTHON", "PI_CODING_AGENT_DIR",
                "PI_CODING_AGENT_SESSION_DIR", "GEMINI_CLI_HOME", "COPILOT_HOME", "DSH_HOME",
                "OPENCLAW_HOME", "HERMES_HOME", "XDG_CONFIG_HOME"):
        env.pop(key, None)
    if os.name == "nt":
        stub = root / "test.ps1"
        stub.write_text("""
$ErrorActionPreference = 'Stop'
if ([System.IO.Path]::GetFullPath((Get-Location).Path) -ne [System.IO.Path]::GetFullPath((Resolve-Path $env:USERPROFILE).Path)) { throw 'Isolated home required' }
function Invoke-RestMethod {
    param($Uri)
    Add-Content -LiteralPath requests -Value $Uri
    return @{tag_name = $env:TEST_TAG}
}
function Invoke-WebRequest {
    param([switch]$UseBasicParsing, $Uri, $OutFile)
    Add-Content -LiteralPath requests -Value $Uri
    Copy-Item -LiteralPath (Split-Path $Uri -Leaf) -Destination $OutFile
}
if ($env:TEST_PYTHON) {
    function python {
        if ($env:TEST_PYTHON -eq 'unavailable') { throw 'Missing python' }
        $global:LASTEXITCODE = 1
        Write-Output $env:TEST_PYTHON
    }
}
$options = @($args | Select-Object -Skip 1)
& $args[0] @options
""", encoding="ascii")
        cmd = ["pwsh", "-NoProfile", "-File", stub, SCRIPTS / "install.ps1"]
    else:
        for tool, body in {
            "uname": f'case "$1" in -s) echo {system} ;; -m) echo {arch} ;; esac',
            "curl": '''while [ "$1" != -o ]; do [ "$1" != -q ] || exit 2; shift; done
if [ "$2" = /dev/null ]; then
    echo "$5" >> requests
    echo "https://github.com/shilu-rs/shilu/releases/tag/$TEST_TAG"
    exit 0
fi
echo "$3" >> requests
cp "${3##*/}" "$2"''',
        }.items():
            path = root / tool
            path.write_text("#!/bin/sh\nset -eu\n" + body + "\n")
            path.chmod(0o700)
        cmd = ["sh", SCRIPTS / "install.sh"]
    invalid = [["--mirror", "http://mirror.invalid"], ["--tag", "vbad"]]
    if os.name != "nt":
        invalid.append(["--with-cli"])
    for bad in invalid:
        result = subprocess.run([*cmd, *bad], cwd=root, env=env, capture_output=True)
        assert result.returncode and not (root / "requests").exists()
    if not latest:
        cmd.extend(["--tag", tag, "--mirror", MIRROR])
    if include_optional:
        cmd.append("--with-cli")
        check_python_preflight(cmd, root, env)
    else:
        env["TEST_PYTHON"] = "unavailable"
        if os.name != "nt":
            stub = root / "python3"
            stub.write_text("#!/bin/sh\ntouch python-invoked\nexit 1\n")
            stub.chmod(0o700)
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
        assert not (share / "scripts").exists() and not (root / "python-invoked").exists()
        for file in HELPERS:
            assert (share / file).read_bytes() == (SCRIPTS.parent / file).read_bytes()
        if valid:
            assert all(x in p.stdout for x in (b"Add to PATH", b"shilu onboard", b"shilu status"))
            assert (share / "LICENSE").read_bytes() == (SCRIPTS.parent / "LICENSE").read_bytes()
            assert tag in (share / "SOURCE").read_text()
            launcher = dest.with_name("shilu-cli.cmd" if os.name == "nt" else "shilu-cli")
            assert launcher.exists() == include_optional
            if include_optional:
                demo = subprocess.check_output([launcher, "demo", "--binary", dest], cwd=root, env=env, timeout=30)
                assert b"B decrypted 0 bytes" in demo
            else:
                def native(*args):
                    return subprocess.check_output([dest, *args], cwd=root, env=env, timeout=30)
                native("onboard", "--host", "codex", "--no-schedule")
                assert (root / ".shilu/canonical.db").is_file()
                skill = "skills/shilu-memory/SKILL.md"
                assert (root / ".codex" / skill).read_bytes() == (share / skill).read_bytes()
                assert b'"ok":true' in native("status", "--json")
                native("connect", "--host", "codex", "--disconnect")
                assert (root / ".shilu/canonical.db").is_file()
        log = root / "requests"
        expected = []
        if latest:
            expected.append("https://api.github.com/repos/shilu-rs/shilu/releases/latest" if os.name == "nt"
                            else "https://github.com/shilu-rs/shilu/releases/latest")
        expected += [f"{release}/SHA256SUMS.txt", f"{MIRROR}/{release}/{archive.name}"]
        if include_optional and valid:
            expected.append(f"{MIRROR}/{release}/shilu-cli.pyz")
        assert log.read_text().splitlines() == expected
        log.unlink()


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Run Python without optimization to enable installer checks")
    if len(sys.argv) == 4:
        _, archive, target, exe = sys.argv
        selected = next(t for t in TARGETS if t[-1] == target)
        with tempfile.TemporaryDirectory() as tmp:
            check(Path(tmp).resolve(), *selected, Path(exe).resolve(), release_archive=Path(archive))
        print("PASS actual release installation and offline probes")
        sys.exit(0)
    subprocess.run(["cargo", "build", "--locked", "--offline", "-q", "-p", "shilu"],
                   cwd=SCRIPTS.parent, check=True)
    binary = Path(os.environ.get("CARGO_TARGET_DIR", SCRIPTS.parent / "target")) / "debug" / ("shilu.exe" if os.name == "nt" else "shilu")
    windows = TARGETS[-1] if platform.machine().lower() in ("arm64", "aarch64") else TARGETS[-2]
    for args in [windows] if os.name == "nt" else TARGETS:
        with tempfile.TemporaryDirectory() as tmp:
            check(Path(tmp).resolve(), *args, binary, latest=True)
    with tempfile.TemporaryDirectory() as tmp:
        check(Path(tmp).resolve(), *(windows if os.name == "nt" else TARGETS[0]), binary,
              include_optional=os.name == "nt" and (SCRIPTS / "package_cli.py").is_file())
    print("PASS latest and pinned installs, native onboarding, mirror and corrupt download rejection")
