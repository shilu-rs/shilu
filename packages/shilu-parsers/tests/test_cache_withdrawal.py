"""Late writes from old handles must not survive an erasure."""

import sqlite3
from contextlib import closing

import pytest

from shilu_parsers import CachedOcrBackend, OcrCache, VisualPageSlot


@pytest.mark.parametrize("document", ["doc", None])
def test_ocr_worker_crosses_purge_of_empty_cache(tmp_path, document):
    path = tmp_path / "ocr.sqlite"
    cache = OcrCache(path)
    source = document or "image"

    class Delayed:
        backend_id = "slow"

        def extract_text(self, *args, **kwargs):
            assert OcrCache(path).purge_cache([source]) == 0
            return "private result"

    worker = CachedOcrBackend(Delayed(), cache, document=document)
    worker.extract_text(b"image", content_sha256="image")
    worker.commit_document()
    assert not worker.pending
    reopened = OcrCache(path)
    reopened.put(source, "another", "late result")
    reopened.verify_purged([source])
    assert reopened.get(source, "slow/image" if document else "slow") is None
    reopened.put("keep", "slow", "unrelated")
    assert cache.get("keep", "slow") == "unrelated"
    assert b"private result" not in path.read_bytes()


def test_visual_stale_process_cannot_reinsert_or_rewind_after_restart(tmp_path):
    path = tmp_path / "visual.sqlite"
    first = VisualPageSlot(path, revocation_epoch=1)
    stale = VisualPageSlot(path, revocation_epoch=1)
    first.add_page("doc", 1, b"old", [1], "old")
    assert first.reconcile_epoch(2) == 1
    for old in (stale, VisualPageSlot(path, revocation_epoch=1)):
        with pytest.raises(PermissionError):
            old.add_page("doc", 1, b"old", [1], "late", revocation_epoch=1)
        with pytest.raises(ValueError):
            old.reconcile_epoch(1)
        with pytest.raises(PermissionError):
            old.search_visual_pages([1])
    with closing(sqlite3.connect(path)) as db:
        assert not db.execute("SELECT 1 FROM visual_slots").fetchall()
    first.verify_epoch(2)
    first.add_page("fresh", 1, b"new", [1], "current")
    assert first.search_visual_pages([1])[0][0] == "fresh"


def test_visual_purge_source_fences_same_epoch_and_legacy_upgrade(tmp_path):
    path = tmp_path / "visual.sqlite"
    slots = VisualPageSlot(path, revocation_epoch=5)
    slots.add_page("doc", 1, b"old", [1], "old")
    with closing(sqlite3.connect(path)) as db:
        db.execute("DROP TABLE cache_fence")  # legacy, domain-bound payload
    old = VisualPageSlot(path, revocation_epoch=1)
    with pytest.raises(ValueError):
        old.reconcile_epoch(1)
    assert slots.purge_source("doc") == 1
    with pytest.raises(PermissionError):
        VisualPageSlot(path, revocation_epoch=5).add_page("doc", 1, b"old", [1], "late")


def test_epoch_and_source_withdrawal_are_one_transaction(tmp_path):
    path = tmp_path / "visual.sqlite"
    slots = VisualPageSlot(path)
    slots.add_page("doc", 1, b"old", [1], "old")
    with closing(sqlite3.connect(path)) as db:
        db.execute("""CREATE TRIGGER interrupt_purge BEFORE INSERT ON cache_fence
                      BEGIN SELECT RAISE(ABORT, 'interrupt'); END""")
        with pytest.raises(sqlite3.IntegrityError, match="interrupt"):
            slots.reconcile_epoch(1, purged=["doc"])
        assert slots.search_visual_pages([1])[0][0] == "doc"
        db.execute("DROP TRIGGER interrupt_purge")
    assert slots.reconcile_epoch(1, purged=["doc"]) == 1
    slots.verify_epoch(1, purged=["doc"])
    with pytest.raises(PermissionError):
        slots.add_page("doc", 1, b"late", [1], "late")
