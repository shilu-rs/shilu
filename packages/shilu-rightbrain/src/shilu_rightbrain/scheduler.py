"""Incremental sealing policy. Storage, grants and model transport belong to the host."""

import hashlib
import math
from datetime import UTC, datetime, timedelta
from time import monotonic, sleep, time_ns

from .operators import RunReport, YieldRun

_MAX_MEMO_SOURCE_BYTES = 65536
_YIELD_STATUSES = frozenset(
    {
        "zero_delta", "reindexed", "foreground", "outside_window", "mid_turn", "busy", "net_wipe",
        "window_not_elapsed", "volume_below_threshold", "subscription_throttled", "subscription_unavailable",
        "rejected",
    }
)


def _int_param(params: dict, key: str, default: int, low: int, high: int) -> int:
    value = params.get(key, default)
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{key} must be an integer between {low} and {high}")
    return value


def _week_bounds(now_us: int) -> tuple[str, int, int]:
    now_dt = datetime.fromtimestamp(now_us / 1_000_000, tz=UTC)
    iso = now_dt.isocalendar()
    week_start = datetime.fromisocalendar(iso.year, iso.week, 1).replace(tzinfo=UTC)
    week_end = week_start + timedelta(days=7)
    return (
        f"{iso.year}-W{iso.week:02d}", int(week_start.timestamp() * 1_000_000),
        int(week_end.timestamp() * 1_000_000),
    )


def _session_key(item: dict) -> str:
    for field in ("session_tag", "conversation_id", "source"):
        val = item.get(field)
        if isinstance(val, str) and val.strip():
            return val.strip().lower()
    return ""


def _read_full_witness(host, w: int, first_frame: dict, item: dict) -> tuple[str | None, str]:
    """Read complete canonical text (paginating >4096 B) and verify quote_sha256."""
    total = item.get("total_bytes")
    quote_sha = item.get("quote_sha256")
    if not isinstance(quote_sha, str) or not ("bytes_hex" in item or isinstance(item.get("text"), str)):
        return None, "gone"
    if type(total) is not int or total <= 0:
        return None, "failed"
    buf, piece = bytearray(), item
    while True:
        raw = bytes.fromhex(piece["bytes_hex"]) if "bytes_hex" in piece else piece.get("text", "").encode()
        if (not raw or piece.get("offset") != len(buf) or piece.get("length") != len(raw)
                or piece.get("w") != w or piece.get("quote_sha256") != quote_sha
                or piece.get("total_bytes") != total or hashlib.sha256(raw).hexdigest() != piece.get("range_sha256")):
            return None, "failed"
        if total > _MAX_MEMO_SOURCE_BYTES:
            return None, "oversize"
        buf.extend(raw)
        if len(buf) >= total:
            break
        try:
            frame = host.internal("open", witness=w, offset=len(buf), length=min(4000, total - len(buf)))
            piece, = frame.get("evidence") or ()
        except (OSError, RuntimeError, ValueError):
            return None, "failed"
        if any(frame.get(k) != first_frame.get(k) for k in ("revocation_epoch", "cursor")):
            return None, "failed"
    if len(buf) != total or hashlib.sha256(buf).hexdigest() != quote_sha:
        return None, "failed"
    try:
        return buf.decode(), "ok"
    except UnicodeDecodeError:
        return None, "gone"


def _load_canonical_rows(host, ids: list[int], allowed_ns: set[str]) -> tuple[list[dict], set[int], set[int]]:
    rows, confirmed_gone, failed_open = [], set(), set()
    for w in ids:
        try:
            frame = host.internal("open", witness=w, offset=0, length=4096)
        except (OSError, RuntimeError, ValueError):
            failed_open.add(w)
            continue
        hits = frame.get("evidence") or ()
        if len(hits) != 1:
            denied = not hits and frame.get("reason") == "blocked_by_policy_or_conflict"
            (confirmed_gone if denied else failed_open).add(w)
            continue
        item = hits[0]
        if (item.get("w") != w or item.get("derived") is not False or item.get("namespace") not in allowed_ns):
            confirmed_gone.add(w)
            continue
        full_text, state = _read_full_witness(host, w, frame, item)
        if not full_text or not full_text.strip():
            (failed_open if state == "failed" else confirmed_gone).add(w)
            continue
        row: dict[str, object] = dict(item)
        row.pop("bytes_hex", None)
        row.update(text=full_text, length=len(full_text.encode()), range_sha256=item["quote_sha256"])
        row.setdefault("occurred_us", item.get("occurred_from") or item.get("observed_us") or 0)
        for field in ("actor", "audience_ref", "forward_origin"):
            row.setdefault(field, "unknown")
        if session := _session_key(item):
            row["session_id"] = session
        rows.append(row)
    return rows, confirmed_gone, failed_open


def _active_grace_sessions(host, grace_ids: set[int]) -> set[str]:
    sessions: set[str] = set()
    for w in sorted(grace_ids)[:32]:
        try:
            frame = host.internal("open", witness=w, offset=0, length=64)
        except (OSError, RuntimeError, ValueError):
            continue
        hits = frame.get("evidence") or ()
        if len(hits) == 1 and (sid := _session_key(hits[0])):
            sessions.add(sid)
    return sessions


def _advance_cursor(ids: list[int], *, settled: set[int], blocked: set[int], prior_w: int, status: str) -> int:
    if status in {"window_not_elapsed", "volume_below_threshold", "net_wipe", "busy"}:
        return prior_w
    new_w = prior_w
    for w in ids:
        if w in blocked or w not in settled:
            break
        new_w = w
    return new_w


def settings(params: dict) -> dict:
    return dict(
        batch_size=_int_param(params, "batch_size", 4, 1, 32),
        max_witnesses=_int_param(params, "max_witnesses", 24, 1, 64),
        max_calls=_int_param(params, "max_calls", 8, 1, 32),
        budget_window_seconds=_int_param(params, "budget_window_seconds", 1800, 60, 86400),
        lookback_days=_int_param(params, "lookback_days", 7, 1, 30),
        grace_us=_int_param(params, "mid_turn_grace_seconds", 180, 30, 3600) * 1_000_000,
        idle_seconds=_int_param(params, "foreground_idle_seconds", 15, 1, 300),
    )


class PersistentHttpBudget:
    """Share an atomic bucket across ticks and charge every actual request, including retries."""

    def __init__(self, store, *, max_requests, window_seconds, capacity, refill_per_second,
                 clock_us=None, sleep_fn=None):
        if (max_requests < 1 or window_seconds <= 0 or not math.isfinite(capacity)
                or not math.isfinite(refill_per_second) or capacity < 1 or refill_per_second <= 0):
            raise ValueError("invalid budget")
        self.store = store
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self.window_us = window_seconds * 1_000_000
        self.capacity, self.refill_per_second = capacity, refill_per_second
        self.clock_us = clock_us or (lambda: time_ns() // 1000)
        self.sleep_fn = sleep_fn or sleep
        self.tick_calls = 0

    def _load_unlocked(self, now):
        data = self.store.load()
        if data is None:
            return dict(schema=1, window_start_us=now, window_seconds=self.window_seconds,
                        used_requests=0, tokens=self.capacity, updated_us=now)
        if (not isinstance(data, dict) or data.get("schema") != 1
                or any(type(data.get(k)) is not int or data[k] < 0
                       for k in ("window_start_us", "used_requests", "updated_us"))
                or type(data.get("tokens")) not in (float, int)
                or not math.isfinite(data["tokens"]) or data["tokens"] < 0):
            raise ValueError("invalid budget state")
        if now - data["window_start_us"] >= self.window_us:
            data.update(window_start_us=now, used_requests=0)
        return data

    def remaining(self) -> tuple[int, int]:
        with self.store.lock():
            state = self._load_unlocked(int(self.clock_us()))
            used = max(0, int(state["used_requests"]))
            return max(0, self.max_requests - used), used

    def acquire(self, *, busy, window_open) -> None:
        for _ in range(400):
            if busy() is not False:
                raise YieldRun("foreground")
            if window_open() is not True:
                raise YieldRun("outside_window")
            with self.store.lock():
                now = int(self.clock_us())
                state = self._load_unlocked(now)
                used = int(state["used_requests"])
                if used >= self.max_requests:
                    raise YieldRun("call_limit")
                elapsed_s = max(0.0, (now - int(state["updated_us"])) / 1_000_000.0)
                tokens = min(self.capacity, float(state["tokens"]) + elapsed_s * self.refill_per_second)
                if tokens >= 1.0:
                    state["tokens"] = round(tokens - 1.0, 6)
                    state["used_requests"] = used + 1
                    state["updated_us"] = now
                    state["window_seconds"] = self.window_seconds
                    self.store.save(state)
                    self.tick_calls += 1
                    return
                wait = min(0.1, max(0.001, (1.0 - tokens) / self.refill_per_second))
            self.sleep_fn(wait)
        raise YieldRun("subscription_throttled")


def seal_tick(binding, *, config, cfg, workspace, pending, weekly, store, load_cursor, save_cursor,
              reindex, make_runner, foreground_busy, runner_factory=None, now_us=None,
              dry_run=False, budget_clock_us=None, budget_sleep=None):
    """Schedule only fully observed inputs. Process recovery before charging the pool."""
    now_us = time_ns() // 1000 if now_us is None else int(now_us)
    grants = tuple(sorted(set(binding.namespaces).intersection(config.allowed_namespaces)))
    head = binding.host().coordinates()
    epoch = head["revocation_epoch"]
    memo = binding.root / "memo.db"
    ephemeral = binding.root / "canonical.db.read/ephemeral.db"
    memo_exists = memo.is_file()
    cursor = load_cursor(binding.root) if memo_exists else None
    after_w = int(cursor["last_witness_w"]) if cursor else 0

    def idle(status, count=0, *, used=0, indexed=None):
        return dict(**head, status="ok", memo_status=status, pending=count, calls=0, http_calls=0,
                    budget_used=used, budget_limit=cfg["max_calls"], sealed=0, reused=0,
                    new_episodes=0, reindexed=indexed, last_witness_w=after_w, known_limits=[])

    if memo_exists and not dry_run and (not ephemeral.is_file() or not cursor
                                       or cursor.get("revocation_epoch") != epoch):
        indexed = reindex(binding, binding.host(writer=True, timeout=120))
        save_cursor(binding, after_w, now_us, epoch, week_key=(cursor or {}).get("week_key", ""),
                    week_count=(cursor or {}).get("week_count", 0))
        return idle("reindexed", indexed=indexed)

    min_obs = 0 if cursor else max(0, now_us - cfg["lookback_days"] * 86_400_000_000)
    entries = pending(binding.root, grants, after_w=after_w, min_observed_us=min_obs, limit=cfg["max_witnesses"])
    all_ids = [w for w, _ in entries]
    grace_ids = {w for w, obs in entries if obs > now_us - cfg["grace_us"]}
    eligible_ids = [w for w in all_ids if w not in grace_ids]
    if not eligible_ids and not dry_run:
        return idle("zero_delta", len(grace_ids))
    if dry_run:
        return idle("dry_run", len(eligible_ids))
    start = monotonic()
    budget = PersistentHttpBudget(
        store, max_requests=cfg["max_calls"], window_seconds=cfg["budget_window_seconds"],
        capacity=config.rate_limit.capacity, refill_per_second=config.rate_limit.refill_per_second,
        clock_us=budget_clock_us or (lambda: now_us + int((monotonic() - start) * 1e6)), sleep_fn=budget_sleep,
    )
    rem_calls, used_before = budget.remaining()
    if not rem_calls:
        return idle("call_limit", len(all_ids), used=used_before)
    host = binding.host(writer=True, timeout=120)
    rows, confirmed_gone, failed_open = _load_canonical_rows(host, eligible_ids, set(grants))
    active_sessions = _active_grace_sessions(host, grace_ids)
    def mid_fn(session):
        return bool(session and str(session).lower() in active_sessions)

    options = dict(cwd=workspace, window_open=lambda: True, foreground_busy=foreground_busy, mid_turn=mid_fn)
    if runner_factory is None:
        runner = make_runner(**options, before_request=lambda: budget.acquire(
            busy=foreground_busy, window_open=options["window_open"]))
    else:
        runner = runner_factory(**options)
        orig_dispatch = runner.pool.dispatch

        def metered_dispatch(inputs):
            for _ in inputs:
                budget.acquire(busy=foreground_busy, window_open=options["window_open"])
            return orig_dispatch(inputs)

        runner.pool.dispatch = metered_dispatch
    # Charge each actual HTTP request, including transport retries.
    runner.batch_size = 1
    runner.max_calls = rem_calls

    # Incremental delta seals individual summaries/no_signal only (periods=()).
    if rows:
        report = runner.run(rows, current_count=0, periods=(), last_run_us=None, now_us=now_us)
    else:
        report = RunReport(status="zero_delta")

    settled = set(report.sealed) | set(report.reused) | set(report.rejected) | confirmed_gone
    blocked = set(report.failed) | set(report.skipped) | grace_ids | failed_open
    new_w = _advance_cursor(all_ids, settled=settled, blocked=blocked, prior_w=after_w, status=report.status)

    # Complete weekly episode rollup ONLY when the entire ISO week fits without truncation
    # and all witnesses in that week have already settled past mid-turn grace.
    week_key, wk_start, wk_end = _week_bounds(now_us)
    prior_wk_count = int(cursor.get("week_count", 0)) if (cursor and cursor.get("week_key") == week_key) else 0
    new_episodes = 0
    new_wk_count = prior_wk_count
    if new_w > 0 and not grace_ids and not report.failed and (report.sealed or not memo_exists):
        wk_ids, complete = weekly(binding.root, grants, start_us=wk_start, end_us=wk_end, through_w=new_w)
        if complete and wk_ids:
            wk_rows, _, wk_failed = _load_canonical_rows(host, wk_ids, set(grants))
            if len(wk_rows) == len(wk_ids) and not wk_failed:
                ep_report = runner.run(
                    wk_rows, current_count=prior_wk_count, periods=("week",), last_run_us=None, now_us=now_us,
                )
                new_episodes = ep_report.new_episodes
                if ep_report.status in {"completed", "zero_delta", "ok"} and not ep_report.failed:
                    new_wk_count = len(ep_report.reused) + len(ep_report.sealed)

    reindexed = None
    if memo.is_file() and (report.sealed or new_episodes or not ephemeral.is_file()):
        reindexed = reindex(binding, host)

    final_head = binding.host().coordinates()
    if new_w != after_w or report.sealed or new_episodes:
        save_cursor(
            binding, new_w, now_us, final_head["revocation_epoch"], week_key=week_key, week_count=new_wk_count,
        )
    limits = (
        [dict(code=report.status, label="后台订阅池暂时让路或限流", actionable=False, count=1)]
        if report.status in {"subscription_throttled", "subscription_unavailable"}
        else []
    )
    _, used_after = budget.remaining()
    ok = report.status in ({"ok", "completed", "call_limit"} | _YIELD_STATUSES) and not report.failed
    return dict(
        **final_head, status="ok" if ok else "degraded", memo_status=report.status, pending=len(all_ids),
        calls=budget.tick_calls, http_calls=budget.tick_calls, budget_used=used_after,
        budget_limit=cfg["max_calls"], sealed=len(report.sealed), reused=len(report.reused),
        rejected=len(report.rejected), failed=len(report.failed), skipped=len(report.skipped),
        new_episodes=new_episodes, reindexed=reindexed, last_witness_w=new_w, known_limits=limits,
        coverage_limitations=limits,
    )
