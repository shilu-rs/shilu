"""Exercise real extraction and digest checks with disposable offline releases."""
import hashlib
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile
import zipfile

SCRIPTS = Path(__file__).resolve().parent
RELEASE = "https://github.com/shilu-rs/shilu/releases/download/v0.2.0"
MIRROR = "https://mirror.invalid"
TARGETS = [
    ("Darwin", "arm64", "aarch64-apple-darwin"),
    ("Darwin", "x86_64", "x86_64-apple-darwin"),
    ("Linux", "x86_64", "x86_64-unknown-linux-gnu"),
    ("Linux", "aarch64", "aarch64-unknown-linux-gnu"),
    ("MINGW64_NT", "x86_64", "x86_64-pc-windows-msvc"),
]


def check(root, system, arch, target):
    name = f"shilu-v0.2.0-{target}"
    exe = "shilu.exe" if "windows" in target else "shilu"
    src = root / exe
    src.write_bytes(b"fixture")
    if exe.endswith(".exe"):
        archive = root / (name + ".zip")
        with zipfile.ZipFile(archive, "w") as z:
            z.write(src, f"{name}/{exe}")
    else:
        archive = root / (name + ".tar.gz")
        with tarfile.open(archive, "w:gz") as t:
            t.add(src, f"{name}/{exe}")
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (root / "SHA256SUMS.txt").write_text(f"{digest}  {archive.name}\n", encoding="ascii")
    env = dict(os.environ, SHILU_MIRROR=MIRROR, HOME=str(root), USERPROFILE=str(root),
               PATH=str(root) + os.pathsep + os.environ["PATH"])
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
& $args[0] v0.2.0 --cn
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
        cmd = ["sh", SCRIPTS / "install.sh", "v0.2.0", "--cn"]
    dest = root / ".local/bin" / exe
    for valid in (True, False):
        if not valid:
            archive.write_bytes(b"corrupt")
        p = subprocess.run(cmd, cwd=root, env=env, capture_output=True, timeout=30)
        assert (p.returncode == 0) == valid, p.stderr
        if not valid:
            assert b"SHA-256 mismatch" in p.stderr, p.stderr
        assert dest.read_bytes() == b"fixture"
        log = root / "requests"
        assert log.read_text().splitlines() == [f"{RELEASE}/SHA256SUMS.txt",
                                                f"{MIRROR}/{RELEASE}/{archive.name}"]
        log.unlink()


if __name__ == "__main__":
    for args in TARGETS[-1:] if os.name == "nt" else TARGETS:
        with tempfile.TemporaryDirectory() as tmp:
            check(Path(tmp).resolve(), *args)
    print("PASS installer archive layout, authoritative checksums and corrupt download rejection")
