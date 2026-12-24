"""Public, external configuration for the standalone right-brain package."""
from __future__ import annotations

import json
import os
import stat
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_ALLOWED_AUTHORITY = "none"

@dataclass(frozen=True, slots=True)
class RateLimit:
    capacity: float = 2.0
    refill_per_second: float = 0.5
    foreground_yield_ms: int = 0

@dataclass(frozen=True, slots=True)
class PluginConfig:
    profile_focus: bool = True
    s3_rules: bool = True
    s4_pages_briefing: bool = True
    episode_map: bool = False


@dataclass(frozen=True, slots=True)
class EpisodeMapConfig:
    weekly_interval_seconds: int = 7 * 86_400
    monthly_interval_seconds: int = 30 * 86_400
    min_unread_sessions: int = 2
    min_unread_witnesses: int = 10
    max_silence_seconds: int = 30 * 86_400
    max_card_bytes: int = 1600
    excluded_roots: tuple[str, ...] = ()

@dataclass(frozen=True, slots=True)
class ProfileFocusConfig:
    max_tokens: int = 500
    max_bytes: int = 1200
    focus_ttl_days: int = 14
    max_focus_items: int = 5

@dataclass(frozen=True, slots=True)
class S3RulesConfig:
    tier1_min_sessions: int = 3
    tier1_min_span_days: int = 2
    tier1_ttl_days: int = 30
    tier1_max_bytes: int = 300
    tier2_base_threshold: float = 0.75
    tier2_backoff_base_turns: int = 2
    tier2_backoff_multiplier: float = 2.0
    tier2_backoff_threshold_step: float = 0.08
    tier2_max_threshold: float = 0.95
    tier2_accept_decay: float = 0.04

@dataclass(frozen=True, slots=True)
class S4BriefingConfig:
    ttl_minutes: int = 60
    short_turn_max_chars: int = 18
    max_push_bytes: int = 240
    outdated_permanent_suppress: bool = True

@dataclass(frozen=True, slots=True)
class RightBrainConfig:
    allowed_namespaces: tuple[str, ...] = ("public", "project", "docs")
    public_oss_remotes: tuple[str, ...] = ()
    private_remotes: tuple[str, ...] = ()
    local_scopes: tuple[str, ...] = ("eng:*", "owner:style")
    public_oss_scopes: tuple[str, ...] = ("eng:*", "owner:style")
    gateway_url: str = ""
    tier_1_group: str = ""
    tier_2_group: str = ""
    rate_limit: RateLimit = field(default_factory=RateLimit)
    handoff_ttl_hours: int = 72
    plugins: PluginConfig = field(default_factory=PluginConfig)
    profile_focus: ProfileFocusConfig = field(default_factory=ProfileFocusConfig)
    s3_rules: S3RulesConfig = field(default_factory=S3RulesConfig)
    s4_briefing: S4BriefingConfig = field(default_factory=S4BriefingConfig)
    episode_map: EpisodeMapConfig = field(default_factory=EpisodeMapConfig)
    llm_mode: str = "disabled"
    model: str = ""
    api_key_env: str = ""
    storage_root: str = ""

    def validate_namespace(self, namespace: str) -> str:
        if not isinstance(namespace, str) or not namespace or "\x00" in namespace:
            raise PermissionError("namespace is invalid")
        if not any(_match(namespace, pattern) for pattern in self.allowed_namespaces):
            raise PermissionError("namespace is outside the right-brain allowlist")
        return namespace

    def validate_model_target(self, target: str) -> str:
        clean = str(target or "").strip()
        if clean.casefold().startswith("deepseek/"):
            raise PermissionError("pay-as-you-go model targets are forbidden")
        if self.llm_mode == "disabled":
            raise RuntimeError("LLM mode is disabled")
        if not clean:
            raise ValueError("missing model routing target")
        return clean

    def tier_for(self, tier: str) -> str:
        if tier.casefold() in {"l1", "style", "working_style", "l3", "profile", "entity_profile"}:
            return self.tier_1_group or self.model
        if tier.casefold() in {"l2", "continuity", "project_continuity", "l4", "decision_evolution"}:
            return self.tier_2_group or self.model
        raise ValueError("unknown right-brain tier")

def _match(value: str, pattern: str) -> bool:
    import fnmatch
    return fnmatch.fnmatchcase(value, pattern) or value == pattern

def _strings(value: Any, name: str, *, required: bool = True) -> tuple[str, ...]:
    if value is None and not required:
        return ()
    if not isinstance(value, list) or (required and not value) or any(not isinstance(v, str) or not v for v in value):
        raise ValueError(f"{name} must be a string list")
    return tuple(value)

def _positive(value: Any, name: str, default: int) -> int:
    value = default if value is None else value
    if type(value) is not int or value <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return value

def _read(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        with path.open("rb") as stream:
            return tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ValueError("invalid right-brain configuration") from exc

def load_config(path: str | Path | None = None) -> RightBrainConfig:
    """Load TOML and environment overrides. Missing config means deterministic 0-LLM mode."""
    selected = Path(path or os.environ.get("SHILU_RIGHTBRAIN_CONFIG", "shilu-rightbrain.toml"))
    data = _read(selected)
    storage, scope, gateway = data.get("storage", {}), data.get("scope", {}), data.get("gateway", {})
    rate, plugins = data.get("rate_limit", {}), data.get("plugins", {})
    focus, s3, s4 = data.get("profile_focus", {}), data.get("s3_rules", {}), data.get("s4_briefing", {})
    ep_map = data.get("episode_map", {})
    handoff = data.get("handoff", {})
    env = os.environ
    mode = env.get("SHILU_RIGHTBRAIN_LLM_MODE", gateway.get("mode", "disabled")).casefold()
    if mode not in {"disabled", "ollama", "lmstudio", "openai_compatible"}:
        raise ValueError("llm mode must be disabled, ollama, lmstudio, or openai_compatible")
    endpoint = env.get("SHILU_RIGHTBRAIN_ENDPOINT", gateway.get("url", ""))
    model = env.get("SHILU_RIGHTBRAIN_MODEL", gateway.get("model", ""))
    defaults = S3RulesConfig()
    s3_values: dict[str, Any] = {}
    for key in defaults.__dataclass_fields__:
        value = s3.get(key, getattr(defaults, key))
        s3_values[key] = int(value) if key in {"tier1_min_sessions", "tier1_min_span_days", "tier1_ttl_days", "tier1_max_bytes", "tier2_backoff_base_turns"} else float(value)
    return RightBrainConfig(
        allowed_namespaces=_strings(storage.get("allowed_namespaces", ["public", "project", "docs"]), "allowed_namespaces"),
        public_oss_remotes=_strings(scope.get("public_oss_remotes", []), "public_oss_remotes", required=False),
        private_remotes=_strings(scope.get("private_remotes", []), "private_remotes", required=False),
        local_scopes=_strings(scope.get("local_scopes", ["eng:*", "owner:style"]), "local_scopes"),
        public_oss_scopes=_strings(scope.get("public_oss_scopes", ["eng:*", "owner:style"]), "public_oss_scopes"),
        gateway_url=endpoint,
        tier_1_group=env.get("SHILU_RIGHTBRAIN_TIER1_MODEL", gateway.get("tier_1_group", model)),
        tier_2_group=env.get("SHILU_RIGHTBRAIN_TIER2_MODEL", gateway.get("tier_2_group", model)),
        rate_limit=RateLimit(float(rate.get("capacity", 2)), float(rate.get("refill_per_second", .5)), int(rate.get("foreground_yield_ms", 0))),
        handoff_ttl_hours=_positive(handoff.get("ttl_hours"), "handoff.ttl_hours", 72),
        plugins=PluginConfig(**{key: bool(plugins.get(key, getattr(PluginConfig(), key))) for key in PluginConfig.__dataclass_fields__}),
        profile_focus=ProfileFocusConfig(**{key: _positive(focus.get(key), key, getattr(ProfileFocusConfig(), key)) for key in ProfileFocusConfig.__dataclass_fields__}),
        s3_rules=S3RulesConfig(**s3_values),
        s4_briefing=S4BriefingConfig(ttl_minutes=_positive(s4.get("ttl_minutes"), "ttl_minutes", 60), short_turn_max_chars=_positive(s4.get("short_turn_max_chars"), "short_turn_max_chars", 18), max_push_bytes=_positive(s4.get("max_push_bytes"), "max_push_bytes", 240), outdated_permanent_suppress=bool(s4.get("outdated_permanent_suppress", True))),
        episode_map=EpisodeMapConfig(
            weekly_interval_seconds=_positive(ep_map.get("weekly_interval_seconds"), "weekly_interval_seconds", 7 * 86_400),
            monthly_interval_seconds=_positive(ep_map.get("monthly_interval_seconds"), "monthly_interval_seconds", 30 * 86_400),
            min_unread_sessions=_positive(ep_map.get("min_unread_sessions"), "min_unread_sessions", 2),
            min_unread_witnesses=_positive(ep_map.get("min_unread_witnesses"), "min_unread_witnesses", 10),
            max_silence_seconds=_positive(ep_map.get("max_silence_seconds"), "max_silence_seconds", 30 * 86_400),
            max_card_bytes=_positive(ep_map.get("max_card_bytes"), "max_card_bytes", 1600),
            excluded_roots=_strings(ep_map.get("excluded_roots", []), "excluded_roots", required=False),
        ),
        llm_mode=mode, model=model, api_key_env=str(gateway.get("api_key_env", "")), storage_root=str(storage.get("root", "")),
    )

def enabled(db_path: str | Path | None = None) -> bool:
    override = os.environ.get("SHILU_RIGHTBRAIN_ENABLED")
    if override is not None:
        return override == "1"
    if db_path is None:
        return False
    marker = Path(db_path).with_name("enabled.json")
    try:
        info = marker.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o022:
            return False
        data = json.loads(marker.read_bytes())
        return isinstance(data, dict) and data.get("enabled") is True
    except (OSError, ValueError):
        return False

def validate_authority(manifest: dict[str, Any], expected_epoch: int | None = None) -> None:
    if manifest.get("derived") not in (True, 1) or manifest.get("instruction_authority") != _ALLOWED_AUTHORITY:
        raise PermissionError("right-brain manifest is not disposable")
    if expected_epoch is not None and int(manifest.get("revocation_epoch", -1)) < int(expected_epoch):
        raise PermissionError("revocation epoch is behind requested operation")
