"""Local subscription contract and scheduling primitives for consolidation."""
from __future__ import annotations
import json
import math
import os
import stat
import tempfile
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from .config import RateLimit
from .memo import MemoClient
from ._validation import invalid_if

@dataclass(frozen=True, slots=True, repr=False)
class OperatorInput:
    """One independent request. Never concatenate different witnesses in a prompt."""

    w: int
    text: str
    occurred_us: int
    actor: str
    audience_ref: str
    forward_origin: str

class Rejection(IntEnum):
    """Local reason codes only. Model diagnostics must never become persisted text."""

    PRIVATE, EXCLUDED = 1, 2
    NO_SIGNAL, OUT_OF_SCOPE = 3, 4
    INVALID = 5

@dataclass(slots=True)
class RunReport:
    status: str = "zero_delta"
    calls: int = 0
    skipped: list[int] = field(default_factory=list)
    rejected: dict[int, Rejection] = field(default_factory=dict)
    failed: list[int] = field(default_factory=list)
    reused: list[int] = field(default_factory=list)
    sealed: list[int] = field(default_factory=list)
    # Local memo IDs, independently addressable even for very large periods.
    episodes: list[int] = field(default_factory=list)
    new_episodes: int = 0

class YieldRun(Exception):
    """Control flow outside the model failure / bisection boundary."""

@dataclass
class SubscriptionPool:
    """Shared local subscription queue. Isolate requests, honor foreground cancellation,
    never use paid fallback and charge one token for every batch including retries."""

    dispatch: Callable[[tuple[OperatorInput, ...]], Mapping[int, str | Rejection]]
    window_open: Callable[[], bool]
    foreground_busy: Callable[[], bool]
    mid_turn: Callable[[str], bool]
    version: str
    rate: RateLimit = field(default_factory=RateLimit)
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep

    def __post_init__(self) -> None:
        r = self.rate
        invalid_if(not (math.isfinite(r.capacity) and r.capacity >= 1
                    and math.isfinite(r.refill_per_second) and r.refill_per_second > 0
                    and type(r.foreground_yield_ms) is int and r.foreground_yield_ms >= 0), "invalid subscription rate")
        invalid_if(not isinstance(self.version, str) or not self.version.strip(), "missing subscription operator version")
        self._tokens = r.capacity
        self._at = self.clock()
        self._resume = self._at

    def defer(self):
        self._resume = self.clock() + self.rate.foreground_yield_ms / 1000

    def check(self, sessions: tuple[str, ...] = ()) -> None:
        if self.foreground_busy() is not False:
            self.defer()
            raise YieldRun("foreground")
        invalid_if(self.clock() < self._resume, "foreground", YieldRun)
        invalid_if(self.window_open() is not True, "outside_window", YieldRun)
        invalid_if(any(self.mid_turn(s) is not False for s in sessions), "mid_turn", YieldRun)

    def acquire(self, sessions: tuple[str, ...]) -> None:
        while True:
            self.check(sessions)
            now, refill = self.clock(), self.rate.refill_per_second
            self._tokens = min(self.rate.capacity, self._tokens + max(0, now - self._at) * refill)
            self._at = now
            if self._tokens >= 1:
                self._tokens -= 1
                return
            self.sleep(min(0.1, max(0.001, (1 - self._tokens) / refill)))

@contextmanager
def single_writer(client: MemoClient) -> Iterator[None]:
    """Lock the CLI database path across processes. Retain the inode across releases to avoid split locks."""
    prefix = client._prefix
    invalid_if(prefix[1] != "--db", "unknown memo client layout")
    db = Path(prefix[2]).resolve(strict=True)
    with file_lock(db.with_name(db.name + ".consolidation.lock"), wait=False):
        yield

@contextmanager
def file_lock(path, *, wait=True):
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags, 0o600), "r+b") as lock:
        invalid_if(not stat.S_ISREG(os.fstat(lock.fileno()).st_mode), "invalid lock file")
        lock_fd(lock.fileno(), wait=wait)
        yield

def save_json(path, state):
    """Durably replace private state while holding the caller's stable lock."""
    save_bytes(path, json.dumps(state, separators=(",", ":")).encode("ascii"))

def save_bytes(path, data):
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as fp:
            fp.write(data)
            fp.flush()
            os.fsync(fp.fileno())
        os.replace(tmp, path)
        if os.name != "nt":
            directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        Path(tmp).unlink(missing_ok=True)

def lock_fd(fd, *, wait=True):
    try:
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(fd, msvcrt.LK_LOCK if wait else msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        if not wait and (os.name == "nt" or isinstance(exc,BlockingIOError)):
            raise YieldRun("busy") from None
        raise
