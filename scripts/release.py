"""Local release preflight and native archive builder. No publishing."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tarfile
import tomllib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
LICENSE_SHA = "0d96a4ff68ad6d4b6f1f30f713b18d5184912ba8dd389f86aa7710db079abcb0"


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


# Independently versioned wheels still ship through the same artifact checks.
INDEPENDENT = {"shilu-adapter": "0.1.0", "shilu-ui": "0.1.0"}


def python_packages():
    names = {"shilu-sdk-py": "shilu", "shilu-parsers": "shilu-parsers",
             "shilu-rightbrain": "shilu-rightbrain", "shilu-sync": "shilu-sync"}
    names.update({name: name for name in INDEPENDENT})
    if (ROOT / "packages/shilu-cli").exists():
        names["shilu-cli"] = "shilu-cli"
    if ("shilu-cli" in names) != (ROOT / "scripts/package_cli.py").is_file():
        raise SystemExit("Incomplete optional CLI")
    return names


def preflight(tag):
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]
    version = workspace["version"]
    if tag != f"v{version}" or not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise SystemExit("Tag does not match workspace version")
    if digest(ROOT / "LICENSE") != LICENSE_SHA:
        raise SystemExit("Unexpected LICENSE")
    npm = json.loads((ROOT / "packages/shilu-sdk-ts/package.json").read_text())
    manifests = list((ROOT / "packages").glob("*/pyproject.toml"))
    names = python_packages()
    if {p.parent.name for p in manifests} != names.keys() or npm.get("optionalDependencies"):
        raise SystemExit("Incomplete component list")
    projects = [tomllib.loads(p.read_text())["project"] for p in manifests]
    if any(project["name"] != names[p.parent.name] for p, project in zip(manifests, projects)):
        raise SystemExit("Unexpected Python component")
    components = [(workspace, version), (npm, version)]
    components.extend((p, INDEPENDENT.get(p["name"], version)) for p in projects)
    for project, expected in components:
        if project["version"] != expected or project["license"] != "AGPL-3.0-only":
            raise SystemExit("Mismatched component")
    for path in [*(p.parent for p in manifests), ROOT / "packages/shilu-sdk-ts"]:
        if digest(path / "LICENSE") != LICENSE_SHA:
            raise SystemExit(f"Wrong license in {path.name}")
    log = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    match = re.search(rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## \[|\Z)", log, re.M | re.S)
    if not match or not match[1].strip():
        raise SystemExit(f"Missing CHANGELOG.md section for [{version}]")
    return f"# Shilu {tag}\n\n{match[1].strip()}"


def archive(tag, target, binary, output, unpack_to=None):
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if any(str(p).encode() in binary.read_bytes() for p in (Path.home(), ROOT)):
        raise SystemExit("Remap build paths before packaging the native executable")
    name = f"shilu-{tag}-{target}"
    output.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp) / name
        root.mkdir()
        members = ("LICENSE", "README.md", "README.zh-CN.md", "SECURITY.md", "LICENSING_FAQ.md",
                   "docs/SETUP.md", "docs/recipes/G5_GATEHOOKS.md",
                   "skills/shilu-memory/SKILL.md", "skills/shilu-setup/SKILL.md")
        for member in members:
            (root / member).parent.mkdir(exist_ok=True, parents=True)
            shutil.copy2(ROOT / member, root / member)
        shutil.copy2(binary, root / binary.name)
        manifest = dict(tag=tag, commit=commit, target=target, version=tag[1:], schema=7,
                        dependency_protocol=1, binary_sha256=digest(binary),
                        source=f"https://github.com/shilu-rs/shilu/tree/{commit}",
                        license_sha256=LICENSE_SHA)
        (root / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        if "windows" in target:
            # Exported files use Unix epoch timestamps, earlier than ZIP supports.
            path = output.resolve() / f"{name}.zip"
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, strict_timestamps=False) as bundle:
                for member in sorted(root.rglob("*")):
                    if member.is_file():
                        bundle.write(member, member.relative_to(temp))
        else:
            def anonymous(member):
                member.uid = member.gid = 0
                member.uname = member.gname = ""
                return member

            path = output.resolve() / f"{name}.tar.gz"
            with tarfile.open(path, "w:gz") as bundle:
                bundle.add(root, arcname=name, filter=anonymous)
        dest = unpack_to.resolve() if unpack_to else Path(temp) / "unpacked"
        dest.mkdir(parents=True)
        shutil.unpack_archive(path, dest)
        unpacked = dest / name
        for member in members:
            if digest(unpacked / member) != digest(ROOT / member):
                raise SystemExit(f"Release member mismatch: {member}")
        exe = unpacked / binary.name
        if (digest(exe) != manifest["binary_sha256"] or digest(unpacked / "LICENSE") != LICENSE_SHA
                or json.loads((unpacked / "manifest.json").read_bytes()) != manifest):
            raise SystemExit("Archive readback mismatch")
        if subprocess.check_output([exe, "--version"], text=True).strip() != f"shilu {tag[1:]}":
            raise SystemExit("Unexpected native version")
        if "--dependencies" not in subprocess.check_output([exe, "verify", "--help"], text=True):
            raise SystemExit("Missing dependency verifier")
        for command in ("onboard", "connect", "sync", "status", "uninstall"):
            subprocess.run([exe, command, "--help"], check=True, stdout=subprocess.DEVNULL)
        subprocess.run([sys.executable, ROOT / "scripts/test_install.py", path, target, binary], check=True)
        print(path, digest(Path(path)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("tag")
    parser.add_argument("--target")
    parser.add_argument("--binary", type=Path)
    parser.add_argument("--output", type=Path, default=Path("dist"))
    parser.add_argument("--unpack-to", type=Path, help="Keep the unpacked release in a new directory")
    args = parser.parse_args()
    print(preflight(args.tag))
    if args.target or args.binary or args.unpack_to:
        if not args.binary or not args.target or not re.fullmatch("[a-z0-9_-]+", args.target):
            parser.error("Supply a target and binary together")
        archive(args.tag, args.target, args.binary, args.output, args.unpack_to)
