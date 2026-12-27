"""Single-writer, host-driven background consolidation over sealed evidence."""
from __future__ import annotations
import re
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from functools import partial
from typing import Any
from .config import RightBrainConfig
from .episode_periods import GRANULARITIES, _group_by_period, sanitize_capture_text
from .history_hint import navigation_only
from .memo import MemoClient, MemoError
from .operator_memo import MemoReuse, Source, has_visible_text, prepare
from .operators import Rejection, RunReport, SubscriptionPool, YieldRun, single_writer
from .scope import allowed_card_scopes
from ._validation import invalid_if

OVERRIDE = "若与原件或最新提交冲突，必须以原件或最新提交覆写本条。"
_RULE = re.compile(r"IF[ \t]+([^→]+?)[ \t]+→[ \t]+([^→]+)")
_OMISSION = re.compile(
    r"其[余他](?:条款|内容|部分)?(?:均)?(?:保持)?不变|同前|同上|省略|略去|"
    r"(?:^|[\W_])略(?:$|[\W_])|\bunchanged\b|\bas before\b|…|\.{3}",
    re.I,
)


def validate_card(card: str, *, previous="", explicit_delete=False, min_retention=0.7):
    """One complete rule plus literal override per line. Count content without boilerplate."""
    if not 0 < min_retention <= 1 or type(explicit_delete) is not bool:
        raise ValueError("invalid card policy")
    if not card.strip():
        return () if explicit_delete else ("empty_card",)
    errors = []
    for i, line in enumerate(card.splitlines(), 1):
        if not line.strip():
            continue
        body = line.strip().removesuffix(OVERRIDE).strip()
        if not line.strip().endswith(OVERRIDE) or OVERRIDE in body:
            errors.append((i, "missing_override"))
        match = _RULE.fullmatch(body)
        if not match or not all(re.search(r"\w", s) for s in match.groups()):
            errors.append((i, "invalid_rule"))
        if not explicit_delete and _OMISSION.search(body):
            errors.append((i, "omission"))

    def size(text):
        return len(re.sub(r"\s+|^IF\b|→", "", text.replace(OVERRIDE, ""), flags=re.M))

    if not explicit_delete and size(card) < min_retention * size(previous):
        errors.append("collapse")
    return tuple(errors)


def compile_with_bisection(
    items: list[Any], compiler: Callable[[list[Any]], Any], *, retry: type[Exception] = Exception,
) -> tuple[Any, list[Any]]:
    """Retry a failed model batch by recursively bisecting until bad items are isolated."""
    if not items:
        return [], []
    try:
        return compiler(items), []
    except retry:
        if len(items) == 1:
            return None, list(items)
        middle = len(items) // 2
        left, bad_left = compile_with_bisection(items[:middle], compiler, retry=retry)
        right, bad_right = compile_with_bisection(items[middle:], compiler, retry=retry)
        result = [part for part in (left, right) if part is not None]
        return result, bad_left + bad_right

def should_run_consolidation(*, last_run_us: int, now_us: int, unread_sessions: int, unread_witnesses: int,
                             min_interval_seconds: int = 3600, min_unread_sessions: int = 2, min_unread_witnesses: int = 10,
                             max_silence_seconds: int = 86_400) -> tuple[bool, str]:
    """Hybrid time-window x unread-volume watermark gate with zero-delta fast exit."""
    if unread_sessions <= 0 and unread_witnesses <= 0:
        return False, "zero_delta"
    elapsed = max(0, (int(now_us) - int(last_run_us)) // 1_000_000)
    if elapsed >= max_silence_seconds:
        return True, "max_silence_fallback"
    if elapsed < min_interval_seconds:
        return False, "window_not_elapsed"
    if unread_sessions >= min_unread_sessions or unread_witnesses >= min_unread_witnesses:
        return True, "hybrid_watermark_reached"
    return False, "volume_below_threshold"

def exceeds_net_wipe(current: int, target: int, *, revocation_rebuild: bool = False) -> bool:
    """The existing replacement guard excludes explicit revocation rebuilds."""
    return current > 0 and (current - target) / current > 0.30 and not revocation_rebuild

class _BatchFailure(Exception):
    pass

def _dispatch(pool: SubscriptionPool, batch: list[Source]) -> dict[int, str | Rejection]:
    """Treat malformed, missing or surplus output as failure of the whole batch."""
    inputs = tuple(src.request for src in batch)
    try:
        result = pool.dispatch(inputs)
        if (not isinstance(result, Mapping) or any(type(w) is not int for w in result)
                or set(result) != {r.w for r in inputs}):
            raise ValueError
        checked = {}
        for w, value in result.items():
            if value is Rejection.NO_SIGNAL:
                checked[w] = value
                continue
            if type(value) is not str:
                raise ValueError
            clean = sanitize_capture_text(value).strip()
            if not value.strip() or len(clean.encode()) > 4096:
                raise ValueError
            if not has_visible_text(clean):
                checked[w] = Rejection.PRIVATE
            elif not navigation_only(clean):
                checked[w] = Rejection.NO_SIGNAL
            else:
                checked[w] = clean
        return checked
    except YieldRun as exc:
        if str(exc) == "foreground":
            pool.defer()
        raise
    except PermissionError:
        raise YieldRun("subscription_unavailable") from None
    except Exception as error:
        raise _BatchFailure from error

class ConsolidationRunner:
    """Supply complete canonical rows and the prior accepted count for the same periods.
    Scheduled calls pass last_run_us. All calls use the pool. No-signal decisions seal navigation
    records only. Earlier proofs remain historical. Policy failures create no rows or progress."""

    def __init__(self, client: MemoClient, pool: SubscriptionPool, *, scope: str,
                 config: RightBrainConfig, batch_size: int = 8, max_calls: int = 32):
        if (type(batch_size) is not int or not 1 <= batch_size <= 32 or type(max_calls) is not int or max_calls < 1):
            raise ValueError("invalid background batch limits")
        allowed_card_scopes(scope, False, config)
        invalid_if((not isinstance(scope, str) or len(scope.encode()) > 256
                    or not scope.isprintable() or sanitize_capture_text(scope) != scope), "invalid episode scope")
        self.client, self.pool = client, pool
        self.scope, self.config = scope, config
        self.batch_size, self.max_calls = batch_size, max_calls

    def run(self, rows: Iterable[Mapping[str, Any]], *, current_count: int, periods: Sequence[str] = GRANULARITIES,
            last_run_us: int | None = None, now_us: int | None = None) -> RunReport:
        invalid_if(type(current_count) is not int or current_count < 0, "invalid prior count")
        invalid_if(not set(periods) <= set(GRANULARITIES), "invalid period")
        report = RunReport()
        if isinstance(rows, Sequence) and not rows:
            return report
        try:
            self.pool.check()
            with single_writer(self.client):
                selection = []
                for row in rows:
                    self.pool.check()
                    selection.append(row)
                if selection:
                    self._run(selection, current_count, tuple(periods), last_run_us, now_us, report)
        except YieldRun as stop:
            report.status = str(stop)
        return report

    def _sources(self, selection: list[Mapping[str, Any]], report: RunReport) -> dict[int, Source]:
        sessions = [str(r.get("session_id") or r.get("conversation_id") or "") for r in selection]
        active = {s for s, r in zip(sessions, selection) if s and r.get("mid_turn")}
        sources, seen = {}, set()
        for session, row in zip(sessions, selection):
            self.pool.check()
            w = row.get("w")
            invalid_if(type(w) is not int or not 0 < w < 2**63 or w in seen, "invalid or repeated canonical witness")
            seen.add(w)
            if row.get("mid_turn") or session in active or (session and self.pool.mid_turn(session) is not False):
                report.skipped.append(w)
                continue
            src = prepare(row, session, self.client, self.config)
            if isinstance(src, Rejection):
                report.rejected[w] = src
            else:
                sources[w] = src
        return sources

    def _run(self, selection: list[Mapping[str, Any]], current_count: int, periods: tuple[str, ...],
             last_run_us: int | None, now_us: int | None, report: RunReport) -> None:
        sources = self._sources(selection, report)
        if exceeds_net_wipe(current_count, len(sources)):
            raise YieldRun("net_wipe")
        if not sources:
            raise YieldRun("mid_turn" if report.skipped else "rejected")
        self.pool.check()
        cache = MemoReuse(self.client, self.pool.version, self.scope)
        pending, summaries = self._lookup(cache, sources, report)
        cfg = self.config.episode_map
        if pending and last_run_us is not None:
            ready, reason = should_run_consolidation(
                last_run_us=last_run_us, now_us=time.time_ns() // 1000 if now_us is None else now_us,
                unread_sessions=len({s.session for s in pending if s.session}), unread_witnesses=len(pending),
                min_interval_seconds=cfg.weekly_interval_seconds if "week" in periods else cfg.monthly_interval_seconds,
                min_unread_sessions=cfg.min_unread_sessions, min_unread_witnesses=cfg.min_unread_witnesses,
                max_silence_seconds=cfg.max_silence_seconds)
            if not ready:
                raise YieldRun(reason)

        verified, deferred = [], False
        for src in pending:
            # Even without retries the remaining budget bounds independent requests.
            if len(verified) >= self.max_calls * self.batch_size:
                deferred = True
                break
            self.pool.check(_sessions([src]))
            try:
                if src.verified(self.client):
                    verified.append(src)
                else:
                    report.rejected[src.request.w] = Rejection.INVALID
            except MemoError:
                report.failed.append(src.request.w)
        # Only explicit rejections shrink the selection. Defer failed lookups to a later tick.
        def would_wipe():
            return exceeds_net_wipe(current_count, sum(w not in report.rejected for w in sources))

        if would_wipe():
            raise YieldRun("net_wipe")
        fresh = self._compile(verified, report)
        if deferred:
            report.status = "call_limit"
        summaries.update(fresh)
        if would_wipe():
            raise YieldRun("net_wipe")
        self._guard_rules(cache, verified, fresh, report)
        self._seal(cache, sources, verified, fresh, summaries, periods, report)

    def _lookup(self, cache, sources, report):
        pending, summaries = [], {}
        for w, src in sources.items():
            self.pool.check()
            try:
                hit = cache.summary(src)
                if hit is not None and src.rule_id and validate_card(
                        hit, previous=src.previous_card, explicit_delete=src.explicit_delete):
                    report.failed.append(w)
                    raise YieldRun("partial_failure")
                if hit is not None:
                    report.reused.append(w)
                    summaries[w] = hit
                elif cache.no_signal(src):
                    report.rejected[w] = Rejection.NO_SIGNAL
                else:
                    pending.append(src)
            except MemoError:
                report.failed.append(w)
        return pending, summaries

    def _guard_rules(self, cache, verified, fresh, report):
        """Check every rule before any seal, including a model's no-signal decision."""
        previous = {}
        for src in sorted(verified, key=lambda s: s.request.w):
            w = src.request.w
            if not src.rule_id or (w not in fresh and w not in report.rejected):
                continue
            key = cache.rule_key(src)
            value = fresh.get(w, "")
            try:
                if key not in previous:
                    previous[key] = cache.previous_rule(src)
                valid = (value or report.rejected.get(w) is Rejection.NO_SIGNAL) and not any(
                    validate_card(value, previous=prior, explicit_delete=src.explicit_delete)
                    for prior in (previous[key], src.previous_card))
            except MemoError:
                valid = False
            if not valid:
                report.rejected.pop(w, None)
                report.failed.append(w)
                raise YieldRun("partial_failure")
            previous[key] = value

    def _seal(self, cache, sources, verified, fresh, summaries, periods, report):
        for source in verified:
            if report.rejected.get(source.request.w) is Rejection.NO_SIGNAL:
                self.pool.check(_sessions([source]))
                try:
                    cache.no_signal(source, commit=True)
                except MemoError:
                    del report.rejected[source.request.w]
                    report.failed.append(source.request.w)
        for w, value in fresh.items():
            self.pool.check(_sessions([sources[w]]))
            try:
                cache.summary(sources[w], value)
            except MemoError:
                report.failed.append(w)
                continue
            report.sealed.append(w)

        if periods and summaries and report.status != "call_limit" and not report.failed:
            self.pool.check()
            levels = _group_by_period((dict(sources[w].metadata(), text=value) for w, value in summaries.items()),
                                      scope=self.scope, config=self.config, page_size=32, granularities=periods)
            for cards in levels.values():
                for card in cards:
                    basis = [sources[int(w)] for w in card["witnesses"]]
                    check = partial(self.pool.check, _sessions(basis))
                    check()
                    proof = {s.request.w: s.content_sha256 for s in basis}
                    try:
                        memo_id, created = cache.episode(card, proof, check)
                    except MemoError:
                        # An episode is atomic. Its other periods remain independent.
                        report.failed.extend(w for w in proof if w not in report.failed)
                        continue
                    report.episodes.append(memo_id)
                    report.new_episodes += int(created)
        if report.status == "call_limit":
            return
        if report.failed:
            report.status = "partial_failure"
        elif report.sealed or report.new_episodes:
            report.status = "completed"
        elif report.rejected:
            report.status = "rejected"
        elif report.skipped:
            report.status = "mid_turn"

    def _compile(self, verified: list[Source], report: RunReport) -> dict[int, str]:
        accepted = {}

        def attempt(batch: list[Source]) -> None:
            if report.calls >= self.max_calls:
                report.status = "call_limit"
                return
            sessions = _sessions(batch)
            self.pool.acquire(sessions)
            report.calls += 1
            results = _dispatch(self.pool, batch)
            self.pool.check(sessions)
            for w, value in results.items():
                if isinstance(value, Rejection):
                    report.rejected[w] = value
                else:
                    accepted[w] = value

        for i in range(0, len(verified), self.batch_size):
            chunk = verified[i:i + self.batch_size]
            _, failed = compile_with_bisection(chunk, attempt, retry=_BatchFailure)
            report.failed.extend(s.request.w for s in failed)
            if report.status == "call_limit":
                break
        return accepted

def _sessions(items: list[Source]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(src.session for src in items if src.session))
