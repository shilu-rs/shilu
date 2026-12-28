#!/usr/bin/env python3
"""Offline tests for scripts/render_homebrew_formula.py."""
from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
import render_homebrew_formula as rhf  # noqa: E402


def sample_sums(tag: str) -> str:
    entries = [
        ("1" * 64, f"shilu-{tag}-aarch64-apple-darwin.tar.gz"),
        ("2" * 64, f"shilu-{tag}-x86_64-apple-darwin.tar.gz"),
        ("3" * 64, f"shilu-{tag}-aarch64-unknown-linux-musl.tar.gz"),
        ("4" * 64, f"shilu-{tag}-x86_64-unknown-linux-musl.tar.gz"),
        ("5" * 64, f"shilu-{tag}-x86_64-pc-windows-msvc.zip"),
    ]
    return "\n".join(f"{sha}  {name}" for sha, name in entries) + "\n"


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        sums_path = root / "SHA256SUMS.txt"
        out_path = root / "Formula" / "shilu.rb"
        sums_path.write_text(sample_sums("v0.4.0"), encoding="utf-8")

        subprocess.run(
            [
                sys.executable,
                str(SCRIPTS / "render_homebrew_formula.py"),
                "--tag",
                "v0.4.0",
                "--sums",
                str(sums_path),
                "--output",
                str(out_path),
            ],
            check=True,
        )
        formula = out_path.read_text(encoding="utf-8")
        assert 'version "0.4.0"' in formula
        assert 'license "AGPL-3.0-only"' in formula
        assert 'shilu-v0.4.0-aarch64-apple-darwin.tar.gz' in formula
        assert f'sha256 "{"1" * 64}"' in formula
        assert f'sha256 "{"4" * 64}"' in formula
        assert "windows-msvc" not in formula
        assert 'bin.install "shilu"' in formula
        assert "python" not in formula.lower()
        assert 'pkgshare.install "skills"' in formula
        assert 'pkgshare.install "docs"' in formula
        assert '#{bin}/shilu --version' in formula

        assert 'pkgshare.install "LICENSE"' in formula
        assert 'if setup.file?' in formula and 'shilu onboard' in formula and 'shilu status' in formula
        ruby_checked = False
        if shutil.which("ruby"):
            subprocess.run(["ruby", "-c", str(out_path)], check=True, capture_output=True)
            ruby_checked = True

        # Accept at most one leading '*' binary mode marker.
        starred = root / "starred.txt"
        starred.write_text(
            "\n".join(f"{line.split()[0]}  *{line.split()[1]}" for line in sample_sums("v0.4.0").splitlines()) + "\n",
            encoding="utf-8",
        )
        assert 'version "0.4.0"' in rhf.render_formula("v0.4.0", rhf.parse_sums(starred))

        # Reject double leading '**' marker.
        double_star = root / "double_star.txt"
        double_star.write_text(
            f'{"1" * 64}  **shilu-v0.4.0-aarch64-apple-darwin.tar.gz\n',
            encoding="utf-8",
        )
        try:
            rhf.parse_sums(double_star)
        except ValueError as exc:
            assert "invalid filename" in str(exc)
        else:
            raise AssertionError("Expected double-star validation error")

        # Reject duplicate entries.
        dup = root / "dup.txt"
        dup.write_text(
            f'{"1" * 64}  shilu-v0.4.0-aarch64-apple-darwin.tar.gz\n'
            f'{"2" * 64}  shilu-v0.4.0-aarch64-apple-darwin.tar.gz\n',
            encoding="utf-8",
        )
        try:
            rhf.parse_sums(dup)
        except ValueError as exc:
            assert "duplicate entry" in str(exc)
        else:
            raise AssertionError("Expected duplicate entry error")

        # Reject malformed digest.
        bad_sha = root / "bad_sha.txt"
        bad_sha.write_text(
            "not-a-sha  shilu-v0.4.0-aarch64-apple-darwin.tar.gz\n",
            encoding="utf-8",
        )
        try:
            rhf.parse_sums(bad_sha)
        except ValueError as exc:
            assert "invalid SHA256SUMS line" in str(exc)
        else:
            raise AssertionError("Expected malformed digest error")

        # Reject missing target checksum.
        incomplete = root / "incomplete.txt"
        incomplete.write_text(
            f'{"1" * 64}  shilu-v0.4.0-aarch64-apple-darwin.tar.gz\n',
            encoding="utf-8",
        )
        try:
            rhf.render_formula("v0.4.0", rhf.parse_sums(incomplete))
        except ValueError as exc:
            assert "Missing checksum" in str(exc)
        else:
            raise AssertionError("Expected missing checksum error")

        # Reject malformed tag.
        try:
            rhf.render_formula("0.4.0", rhf.parse_sums(sums_path))
        except ValueError as exc:
            assert "Tag must match" in str(exc)
        else:
            raise AssertionError("Expected tag validation error")

    ruby_note = "ruby -c passed" if ruby_checked else "ruby not installed (syntax check skipped)"
    print(f"PASS homebrew formula rendering, validation guards ({ruby_note})")


if __name__ == "__main__":
    main()
