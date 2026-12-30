"""Scoped, snapshot-bound access to authorized originals."""
from ._originals import multi_round_read
from .memo import MemoClient, MemoError
from .native_reader import open_verified
from .query import retrieval_query, is_whole_summary_query

__all__ = ["multi_round_read", "retrieval_query", "is_whole_summary_query", "open_verified", "MemoClient", "MemoError"]
