"""Cross-check the wheel inventory, independent version pins and source warning."""
import tomllib

import pytest

import release
from v7_arch_ratchet import PRODUCTION_CRATES, production_total


def test_release_channels(monkeypatch):
    version = tomllib.loads((release.ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    tag = f"v{version}"
    assert release.preflight(tag).startswith(f"# Shilu {tag}")
    assert release.INDEPENDENT == {"shilu-ui": "0.1.0", "shilu-adapter": "0.1.0"}
    assert set(release.INDEPENDENT) <= release.python_packages().keys()
    monkeypatch.setitem(release.INDEPENDENT, "shilu-ui", version)
    with pytest.raises(SystemExit, match="Mismatched"):
        release.preflight(tag)


def test_source_pressure_warning(capsys):
    counts = dict.fromkeys(PRODUCTION_CRATES, 3800)
    assert production_total(counts) == 19000
    assert not capsys.readouterr().err
    counts["shilu"] += 1
    assert production_total(counts) == 19001
    assert "WARNING" in capsys.readouterr().err
