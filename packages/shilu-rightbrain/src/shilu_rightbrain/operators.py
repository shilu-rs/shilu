"""Local subscription contract and scheduling primitives for consolidation."""

from __future__ import annotations

import math
import os
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path

from .config import RateLimit
from .memo import MemoClient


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

    PRIVATE = 1
    EXCLUDED = 2
    NO_SIGNAL = 3
    OUT_OF_SCOPE = 4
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
    """A host-supplied, machine-local background subscription queue.

    The host must isolate each request, honor foreground cancellation inside
    dispatch and never route to a paid API. One token admits one bounded batch,
    including every retry. Share this pool across ticks to retain its rate.
    """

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
        if not (math.isfinite(r.capacity) and r.capacity >= 1
                and math.isfinite(r.refill_per_second) and r.refill_per_second > 0
                and type(r.foreground_yield_ms) is int and r.foreground_yield_ms >= 0):
            raise ValueError("invalid subscription rate")
        if not isinstance(self.version, str) or not self.version.strip():
            raise ValueError("missing subscription operator version")
        self._tokens = r.capacity
        self._at = self.clock()
        self._resume = self._at

    def defer(self):
        self._resume = self.clock() + self.rate.foreground_yield_ms / 1000

    def check(self, sessions: tuple[str, ...] = ()) -> None:
        if self.foreground_busy() is not False:
            self.defer()
            raise YieldRun("foreground")
        if self.clock() < self._resume:
            raise YieldRun("foreground")
        if self.window_open() is not True:
            raise YieldRun("outside_window")
        if any(self.mid_turn(s) is not False for s in sessions):
            raise YieldRun("mid_turn")

    def acquire(self, sessions: tuple[str, ...]) -> None:
        while True:
            self.check(sessions)
            now = self.clock()
            refill = self.rate.refill_per_second
            self._tokens = min(self.rate.capacity, self._tokens + max(0, now - self._at) * refill)
            self._at = now
            if self._tokens >= 1:
                self._tokens -= 1
                return
            self.sleep(min(0.1, max(0.001, (1 - self._tokens) / refill)))


@contextmanager
def single_writer(client: MemoClient) -> Iterator[None]:
    """One non-blocking OS lock per canonical path, including across processes.

    M1b exposes the explicit database argument only in the immutable CLI prefix.
    Keep the empty inode across releases so waiters cannot lock a second inode.
    """
    prefix = client._prefix
    if prefix[1] != "--db":
        raise ValueError("unknown memo client layout")
    db = Path(prefix[2]).resolve(strict=True)
    lock = db.with_name(db.name + ".consolidation.lock")
    fd = os.open(lock, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        if os.name == "nt":
            import msvcrt

            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            except OSError:
                raise YieldRun("busy") from None
        else:
            import fcntl

            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise YieldRun("busy") from None
        yield
    finally:
        os.close(fd)
