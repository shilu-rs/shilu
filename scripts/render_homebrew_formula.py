#!/usr/bin/env python3
"""Render a Homebrew formula for shilu from a release SHA256SUMS.txt file."""
from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

TAG_RE = re.compile(r"^v([0-9]+\.[0-9]+\.[0-9]+)$")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
TARGETS = (
    ("macos_arm", "aarch64-apple-darwin"),
    ("macos_intel", "x86_64-apple-darwin"),
    ("linux_arm", "aarch64-unknown-linux-musl"),
    ("linux_intel", "x86_64-unknown-linux-musl"),
)


def parse_sums(path: Path) -> dict[str, str]:
    digests: dict[str, str] = {}
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2 or not SHA_RE.fullmatch(parts[0]):
            raise ValueError(f"{path}:{lineno}: invalid SHA256SUMS line")
        filename = parts[1][1:] if parts[1].startswith("*") else parts[1]
        if not filename or filename.startswith("*"):
            raise ValueError(f"{path}:{lineno}: invalid filename in SHA256SUMS line")
        if filename in digests:
            raise ValueError(f"{path}:{lineno}: duplicate entry for {filename}")
        digests[filename] = parts[0]
    return digests


def render_formula(tag: str, sums: dict[str, str], repo: str = "shilu-rs/shilu") -> str:
    match = TAG_RE.fullmatch(tag)
    if not match:
        raise ValueError(f"Tag must match vX.Y.Z, got: {tag!r}")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise ValueError(f"Invalid GitHub repo slug: {repo!r}")
    version = match.group(1)
    base = f"https://github.com/{repo}/releases/download/{tag}"
    resolved: dict[str, tuple[str, str]] = {}
    for key, target in TARGETS:
        archive = f"shilu-{tag}-{target}.tar.gz"
        digest = sums.get(archive)
        if not digest:
            raise ValueError(f"Missing checksum for required archive: {archive}")
        resolved[key] = (f"{base}/{archive}", digest)

    return f'''class Shilu < Formula
  desc "Local, verifiable AI memory with evidence-backed provenance and local erasure"
  homepage "https://github.com/{repo}"
  version "{version}"
  license "AGPL-3.0-only"

  on_macos do
    on_arm do
      url "{resolved["macos_arm"][0]}"
      sha256 "{resolved["macos_arm"][1]}"
    end
    on_intel do
      url "{resolved["macos_intel"][0]}"
      sha256 "{resolved["macos_intel"][1]}"
    end
  end

  on_linux do
    on_arm do
      url "{resolved["linux_arm"][0]}"
      sha256 "{resolved["linux_arm"][1]}"
    end
    on_intel do
      url "{resolved["linux_intel"][0]}"
      sha256 "{resolved["linux_intel"][1]}"
    end
  end

  def install
    bin.install "shilu"
    pkgshare.install "LICENSE"
    (pkgshare/"SOURCE").write "https://github.com/{repo}/tree/{tag}"
    pkgshare.install "skills" if Dir.exist?("skills")
    pkgshare.install "docs" if Dir.exist?("docs")
  end

  def caveats
    message = <<~EOS
      Preview local discovery with shilu onboard --dry-run.
      Run shilu onboard to connect, then shilu status to inspect coverage.
    EOS
    setup = pkgshare/"docs/SETUP.md"
    message << "#{{setup}}\\n" if setup.file?
    message
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/shilu --version")
    db = testpath/"canonical.db"
    trust = testpath/"trust"
    system bin/"shilu", "--db", db, "--trust", trust, "init"
    system bin/"shilu", "--db", db, "--trust", trust, "clip", "Orchid ships on Friday.", "--source", "schedule"
    out = shell_output("#{{bin}}/shilu --db #{{db}} --trust #{{trust}} locate Orchid")
    assert_match "Orchid", out
    system bin/"shilu", "--db", db, "--trust", trust, "doctor"
  end
end
'''


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render Homebrew Formula/shilu.rb from SHA256SUMS.txt.")
    parser.add_argument("--tag", required=True, help="Release tag (e.g. v0.4.0)")
    parser.add_argument("--sums", required=True, type=Path, help="Path to SHA256SUMS.txt")
    parser.add_argument("--repo", default="shilu-rs/shilu", help="GitHub owner/repo")
    parser.add_argument("--output", type=Path, help="Output file path (default: stdout)")
    args = parser.parse_args(argv)
    formula = render_formula(args.tag, parse_sums(args.sums), repo=args.repo)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(formula, encoding="utf-8")
    else:
        sys.stdout.write(formula)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
