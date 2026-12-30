"""Verify the actual Python, zipapp and Node distributions and bind them to a native build."""
import base64
from hashlib import sha256
from email.parser import BytesParser
import json
import platform
from pathlib import Path
import subprocess
import sys
import tarfile
from zipfile import ZipFile

from release import INDEPENDENT, digest, LICENSE_SHA, preflight, python_packages, ROOT


def check(directory, binary):
    name, version = subprocess.check_output([binary, "--version"], text=True).split()
    assert name == "shilu"
    tag = f"v{version}"
    preflight(tag)
    expected = set(python_packages().values())
    zipapps = int("shilu-cli" in expected)
    count = len(expected) + zipapps + 1
    license_text = (ROOT / "LICENSE").read_bytes()
    artifacts = {}
    for path in sorted(directory.iterdir()):
        artifact_version = version
        if path.suffix in (".whl", ".pyz"):
            with ZipFile(path) as z:
                names = z.namelist()
                metas = [n for n in names if n.endswith(".dist-info/METADATA")]
                assert metas and z.testzip() is None
                projects = set()
                for name in metas:
                    info = BytesParser().parsebytes(z.read(name))
                    artifact_version = INDEPENDENT.get(info["Name"], version)
                    assert info["Version"] == artifact_version and info["License-Expression"] == "AGPL-3.0-only"
                    projects.add(info["Name"])
                    if path.suffix == ".whl":
                        expected.remove(info["Name"])
                        assert info["Summary"] and info["License-File"] == "LICENSE"
                        prefix = name.removesuffix("METADATA")
                        member = prefix + "licenses/LICENSE"
                        assert z.read(member) == license_text
                        checksum = base64.urlsafe_b64encode(sha256(license_text).digest()).rstrip(b"=").decode()
                        row = f"{member},sha256={checksum},{len(license_text)}"
                        assert row.encode() in z.read(prefix + "RECORD").splitlines()
                        assert artifact_version == path.name.split("-")[1]
                        if info["Name"] in INDEPENDENT:
                            # UI assets and adapter modules must survive wheel packaging.
                            src = ROOT / "packages" / info["Name"] / "src"
                            for file in (src / info["Name"].replace("-", "_")).iterdir():
                                if file.is_file() and file.suffix in {".py", ".js", ".html", ".css", ".svg", ".webmanifest"}:
                                    assert z.read(file.relative_to(src).as_posix()) == file.read_bytes(), file
                if path.suffix == ".pyz":
                    assert projects == {"shilu-cli", "shilu-rightbrain"} and z.read("LICENSE") == license_text
                    assert subprocess.check_output([sys.executable, path, "--version"], text=True).strip() == f"shilu-cli {version}"
                    subprocess.run([sys.executable, path, "demo", "--binary", binary.resolve()], check=True)
        elif path.suffix == ".tgz":
            with tarfile.open(path) as tar:
                meta = json.load(tar.extractfile("package/package.json"))
                assert meta["name"] == "shilu" and meta["version"] == version and meta["license"] == "AGPL-3.0-only"
                assert path.name == f"shilu-{version}.tgz"
                assert tar.extractfile("package/LICENSE").read() == license_text
                for module in (".", "./adapters"):
                    entry = meta["exports"][module]
                    for key in ("import", "types"):
                        assert "package/" + entry[key].removeprefix("./") in tar.getnames()
        else:
            continue
        artifacts[path.name] = digest(path)
        print("PASS", path.name, artifact_version, LICENSE_SHA)
    assert not expected and len(artifacts) == count
    assert sum(n.endswith(".pyz") for n in artifacts) == zipapps
    assert sum(n.endswith(".tgz") for n in artifacts) == 1
    manifest = dict(tag=tag, version=version, schema=7, dependency_protocol=1,
                    commit=subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
                    platform=sys.platform, architecture=platform.machine(), binary_sha256=digest(binary),
                    license_sha256=LICENSE_SHA, artifacts=artifacts)
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")


if __name__ == "__main__":
    if not __debug__:
        sys.exit("Run with assertions enabled")
    check(Path(sys.argv[1]), Path(sys.argv[2]))
