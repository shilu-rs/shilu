"""Measurements describe a reader. They cannot confer a native grant."""
import json
from dataclasses import asdict, dataclass, replace


@dataclass(frozen=True)
class ReaderCapability:
    effective_window_tokens: int
    modalities: tuple[str, ...]
    tool_use: bool
    long_context_stability: float
    counter_evidence_habit: float
    latency_budget_ms: int
    auth_clearance: tuple[str, ...]

    def __post_init__(self):
        for field in ("modalities", "auth_clearance"):
            items = getattr(self, field)
            if not isinstance(items, (tuple, list)) or not all(
                    isinstance(x, str) and x and x.strip() == x for x in items):
                raise ValueError(field)
            object.__setattr__(self, field, tuple(sorted(set(items))))
        if not self.modalities or type(self.tool_use) is not bool:
            raise ValueError("invalid reader features")
        for x in (self.effective_window_tokens, self.latency_budget_ms):
            if type(x) is not int or x < 1:
                raise ValueError("invalid budget")
        for x in (self.long_context_stability, self.counter_evidence_habit):
            if type(x) not in (float, int) or not 0 <= x <= 1:
                raise ValueError("invalid measured rate")

    def calibrated(self, **measurements):
        return replace(self, **measurements)

    def to_json(self):
        return json.dumps(asdict(self), sort_keys=True, ensure_ascii=False, allow_nan=False)

    @classmethod
    def from_json(cls, value):
        return cls(**json.loads(value))
