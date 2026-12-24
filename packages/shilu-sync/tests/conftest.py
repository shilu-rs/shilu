from pathlib import Path

import pytest
from sync_cluster import Cluster


@pytest.fixture
def cluster(tmp_path, monkeypatch):
    monkeypatch.setenv("PYTHONPATH", str(Path(__file__).resolve().parents[1] / "src"))
    return Cluster(tmp_path)
