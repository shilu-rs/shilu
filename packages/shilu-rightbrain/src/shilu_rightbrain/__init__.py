"""Deterministic evidence projection and scoped native memo access."""

from .config import EpisodeMapConfig, RightBrainConfig, enabled, load_config, validate_authority
from .incognito import is_incognito_active, is_incognito_turn, strip_incognito_prefix
from .memo import MemoClient, MemoError
from .scope import resolve_scope

__all__ = ["EpisodeMapConfig", "MemoClient", "MemoError", "RightBrainConfig",
           "is_incognito_active", "is_incognito_turn", "strip_incognito_prefix",
           "enabled", "load_config", "resolve_scope", "validate_authority"]
