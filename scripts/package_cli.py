"""Build the portable, stdlib-only Shilu CLI from this checkout."""

from pathlib import Path
import sys
import zipfile


def build(output):
    if sys.version_info < (3, 11):
        raise SystemExit("The bundled CLI requires Python 3.11+")
    packages = Path(__file__).resolve().parents[1] / "packages"
    with output.open("wb") as stream:
        stream.write(b"#!/usr/bin/env python3\n")
        with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as bundle:
            bundle.writestr("__main__.py", "from shilu_cli import main\nraise SystemExit(main())\n")
            for name in ("shilu-cli", "shilu-rightbrain"):
                src = packages / name / "src"
                package = src / name.replace("-", "_")
                if not (package / "__init__.py").is_file():
                    raise SystemExit(f"Missing package {name}")
                for file in sorted(package.rglob("*.py")):
                    bundle.write(file, file.relative_to(src))
    output.chmod(0o755)


if __name__ == "__main__":
    build(Path(sys.argv[1]))
