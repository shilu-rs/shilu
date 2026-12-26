"""Minimal PEP 517 backend so an isolated checkout needs no build dependency."""

import base64
import hashlib
import pathlib
import zipfile


def _metadata():
    return b"Metadata-Version: 2.1\nName: shilu-cli\nVersion: 0.3.2\nRequires-Python: >=3.10\nLicense: AGPL-3.0-only\nProvides-Extra: view\nRequires-Dist: shilu-rightbrain; extra == 'view'\nProvides-Extra: precedents\nRequires-Dist: shilu-rightbrain>=0.3.2; extra == 'precedents'\n"


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    name = "shilu_cli-0.3.2-py3-none-any.whl"
    path = pathlib.Path(wheel_directory) / name
    root = pathlib.Path(__file__).parent
    files = []
    for src in root.rglob("*.py"):
        arc = pathlib.Path("shilu_cli") / src.relative_to(root)
        files.append((src, arc))
    dist = b"Wheel-Version: 1.0\nGenerator: shilu-cli\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
    record = []
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for src, arc in files:
            data = src.read_bytes()
            zf.writestr(str(arc), data)
            record.append((str(arc), data))
        zf.writestr("shilu_cli-0.3.2.dist-info/METADATA", _metadata())
        zf.writestr("shilu_cli-0.3.2.dist-info/WHEEL", dist)
        entry = "[console_scripts]\nshilu-cli = shilu_cli:main\n"
        zf.writestr("shilu_cli-0.3.2.dist-info/entry_points.txt", entry)
        record.extend([
            ("shilu_cli-0.3.2.dist-info/METADATA", _metadata()),
            ("shilu_cli-0.3.2.dist-info/WHEEL", dist),
            ("shilu_cli-0.3.2.dist-info/entry_points.txt", entry.encode()),
        ])
        rows = []
        for arc, data in record:
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
            rows.append(f"{arc},sha256={digest},{len(data)}")
        rows.append("shilu_cli-0.3.2.dist-info/RECORD,,")
        zf.writestr("shilu_cli-0.3.2.dist-info/RECORD", "\n".join(rows) + "\n")
    return name


def prepare_metadata_for_build_wheel(metadata_directory, config_settings=None):
    p = pathlib.Path(metadata_directory) / "shilu_cli-0.3.2.dist-info"
    p.mkdir(parents=True, exist_ok=True)
    (p / "METADATA").write_bytes(_metadata())
    (p / "WHEEL").write_text("Wheel-Version: 1.0\nGenerator: shilu-cli\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
    return p.name
