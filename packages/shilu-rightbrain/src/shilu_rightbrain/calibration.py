"""Disposable calibration over host-authenticated forecasts and live originals."""
import json
import math
from collections import Counter
from collections.abc import Mapping
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
from statistics import mean, median

from ._projection import cache_path, projection as _projection
from ._validation import decode_unique, require
from .dependency_graph import DependencyGraph, _ERRORS, _digest, _failure, _verify, _Live
from .receipt_runtime import _finish, _floor, _hash, _number

_APP = 0x53434131
_LIMITS = ("Survivorship bias and lagged real-world outcomes can distort these observations. "
           "Counterfactuals are unobservable. Citations verify originals, not causal attribution.")

def _label(value):
    return isinstance(value, str) and value.strip()

def _finite(value):
    return type(value) in (float, int) and math.isfinite(value)

def _fields(item):
    refs = item["witnesses"]
    require(isinstance(refs, list) and refs and isinstance(item["grants"], list)
            and item["grants"] and all(_label(g) for g in item["grants"]), "invalid binding")
    ids = [r["witness_id"] for r in refs]
    require(all(_number(w) and w for w in ids)
            and all(r["namespace"] in item["grants"] and _digest(r["quote_sha256"])
                    and _number(r["length"]) and r["length"] > 0 for r in refs), "invalid witness")
    if item["kind"] == "decision":
        p, days = item["forecast_prob"], item["predicted_days"]
        conditions = item["falsification_conditions"]
        require(len(refs) == 1 and _label(item["topic"]) and isinstance(conditions, list)
                and conditions and all(map(_label, conditions)), "missing decision terms")
        require(_finite(p) and 0 <= p <= 1 and (days is None or _finite(days) and days > 0),
                "invalid forecast")
        require(item["receipt_id"] is None or _label(item["receipt_id"]), "invalid receipt ID")
    else:
        days = item["actual_days"]
        require(item["kind"] == "outcome" and _digest(item["decision_id"])
                and type(item["succeeded"]) is bool and len(set(ids[1:])) == len(ids[1:])
                and (days is None or _finite(days) and days >= 0), "invalid outcome")

def _issue(store, kind, ids, **terms):
    refs = []
    for w in ids:
        row = store.first(w)
        refs.append(dict(witness_id=w, namespace=row["namespace"], length=row["total_bytes"],
                         quote_sha256=row["quote_sha256"]))
    item = dict(kind=kind, head_seq=store.seq, head_root=store.root, revocation_epoch=store.epoch,
                grants=sorted(set(store.allow)), witnesses=refs, **terms)
    item[kind + "_id"] = _hash(item)
    _fields(item)
    require(_open(store, item), "unavailable original")
    return item

def _open(store, item):
    """Rebind every complete positive read at this head. Never reuse old text."""
    _floor(store, item)
    texts = []
    for ref in item["witnesses"]:
        w, ns, digest = ref["witness_id"], ref["namespace"], ref["quote_sha256"]
        text = store.original(w, ns, digest)
        if text is None:
            page = store.frame("open", witness=w, offset=0, length=2048)
            require(page["body_bytes_decrypted"] == 0 and not page["evidence"]
                    and store.epoch > item["revocation_epoch"], "unavailable original")
        else:
            require(len(text.encode()) == ref["length"], "length mismatch")
        texts.append(text)
    if None in texts:
        return None
    return texts

def _pairs(records, *, authenticated=False):
    decisions, outcomes = {}, {}
    for item in records:
        require(item["kind"] in ("decision", "outcome"), "invalid kind")
        if not authenticated:
            _verify(item, item["kind"] + "_id")
            _fields(item)
        key = item["decision_id"]
        group = decisions if item["kind"] == "decision" else outcomes
        require(key not in group, "duplicate " + item["kind"])
        group[key] = item
    require(outcomes.keys() <= decisions.keys(), "missing decision")
    for key, outcome in outcomes.items():
        decision = decisions[key]
        require(set(decision["grants"]) <= set(outcome["grants"])
                and outcome["head_seq"] >= decision["head_seq"]
                and outcome["revocation_epoch"] >= decision["revocation_epoch"], "invalid linkage")
    return [(decisions[k], outcomes.get(k)) for k in sorted(decisions)]

def _authorized(store, decision, outcome):
    return set((outcome or decision)["grants"]) <= set(store.allow)

def _summarize(store, pairs, topic, minimum):
    forecasts, successes, errors, ratios, overruns = [], [], [], [], []
    counts, citations = Counter(), {}
    pending = erased = 0
    for decision, outcome in pairs:
        if not _authorized(store, decision, outcome):
            continue
        if topic is not None and decision["topic"] != topic:
            continue
        if decision["kind"] == "erased":
            erased += 1
            continue
        original = _open(store, decision)
        texts = _open(store, outcome) if outcome else []
        if original is None or texts is None:
            erased += 1
            continue
        if not outcome:
            pending += 1
            continue
        p, success = decision["forecast_prob"], outcome["succeeded"]
        forecasts.append(p)
        successes.append(int(success))
        errors.append((p - success) ** 2)
        predicted, actual = decision["predicted_days"], outcome["actual_days"]
        timed = predicted is not None and actual is not None
        if timed:
            ratio = actual / predicted
            require(math.isfinite(ratio), "invalid schedule ratio")
            ratios.append(ratio)
            overruns.append(actual - predicted)
        if not success or timed and actual > predicted:
            for ref, text in zip(outcome["witnesses"][1:], texts[1:], strict=True):
                w = ref["witness_id"]
                counts[w] += 1
                citations[w] = dict(ref, text=text)
    n = len(errors)
    sufficient = n >= minimum
    ranked = sorted(counts, key=lambda w: (-counts[w], w))
    spots = [dict(citations[w], occurred_count=counts[w]) for w in ranked if counts[w] >= 2]
    forecast, rate = (mean(forecasts), mean(successes)) if n else (None, None)
    drift = dict(sample_count=len(ratios), mean_ratio=mean(ratios) if ratios else None,
                 median_overrun_days=median(overruns) if ratios else None)
    excluded_bytes = sum(page["body_bytes_decrypted"] for (op, _), page in store.frames.items()
                         if op == "open" and not page["evidence"])
    return dict(status="OK" if sufficient else "INSUFFICIENT_SAMPLE", sufficient_sample=sufficient,
                head_seq=store.seq, head_root=store.root, revocation_epoch=store.epoch,
                resolved_count=n, pending_count=pending, erased_count=erased,
                erased_excluded=bool(erased), unknown_after_erasure=bool(erased),
                body_bytes_decrypted=excluded_bytes, brier_score=mean(errors) if n else None,
                mean_forecast_prob=forecast, actual_success_rate=rate,
                overconfidence_bias=forecast - rate if n else None, schedule_drift=drift,
                recurring_blind_spots=spots if sufficient else [], limitations=_LIMITS)

class CalibrationLedger:
    def __init__(self, binary, db, trust, allow, *, cal_db=None, watermark_path=None, migrate_legacy=False):
        self.migrate_legacy = migrate_legacy
        db = Path(db).resolve()
        self.watermark = Path(watermark_path or str(db) + ".calibration.floor").resolve()
        self.path, self.legacy_path = cache_path(db, self.watermark, "calibration", cal_db)
        # Reuse the dependency reader's path checks and single-root _Live guard only.
        self._guard = DependencyGraph(binary, db, trust, allow, dep_db=self.path,
                                      watermark_path=self.watermark)
        self.allow = self._guard.allow

    def _transaction(self, write=False, *, rebuild=False):
        schema = ("CREATE TABLE records(id TEXT, kind TEXT, envelope TEXT NOT NULL, "
                  "PRIMARY KEY(id,kind)) WITHOUT ROWID")
        return _projection(self.path, self.watermark, write, _APP, schema, rebuild,
                           self.migrate_legacy, self.legacy_path)

    @contextmanager
    def _live(self, grants, path=None, initial=False):
        extra = self._guard._paths(path) if path else self.watermark
        grants = grants.split(",") if isinstance(grants, str) else list(grants)
        require(set(grants) <= set(self.allow), "unauthorized_dependency")
        floor = self.watermark
        with _Live(*self._guard.args, grants) as store:
            if not initial or floor.exists():
                store.prefix(decode_unique(floor.read_bytes()))
            store.frame("locate", query="", fields="index", limit=1)
            if extra != floor:
                store.prefix(decode_unique(extra.read_bytes()))
            try:
                yield store
            finally:
                # Even a rejected outcome may have observed a revocation.
                _finish(store, floor, issue=initial)
                if extra != floor:
                    _finish(store, extra)

    def _load(self, db, store):
        items, erased = [], []
        for key, kind, raw in db.execute("SELECT id,kind,envelope FROM records"):
            item = decode_unique(raw)
            require(item["decision_id"] == key and item["kind"] == kind, "receipt_hash")
            if not db.legacy and kind == "erased":
                erased.append((item, None))
            else:
                items.append(item)
        pairs = _pairs(items, authenticated=not db.legacy)
        if db.legacy:
            db.execute("DELETE FROM records")
            for item in items:
                self._insert(db, item)
            db.legacy = False
            return self._load(db, store)
        gone = store.destroyed(r for item in items for r in item["witnesses"])
        active = []
        for decision, outcome in pairs:
            pair = [decision, outcome] if outcome else [decision]
            if any(r["witness_id"] in gone for item in pair for r in item["witnesses"]):
                if _authorized(store, decision, outcome):
                    require(any(_open(store, item) is None for item in pair), "unsafe erasure")
                key = decision["decision_id"]
                marker = dict(kind="erased", decision_id=key, topic=decision["topic"],
                              grants=pair[-1]["grants"], resolved=bool(outcome))
                db.execute("DELETE FROM records WHERE id=?", (key,))
                self._insert(db, marker)
                erased.append((marker, None))
            else:
                active.append((decision, outcome))
        return active + erased

    @staticmethod
    def _insert(db, item):
        # Neither the host's labels nor the falsification text are scoring inputs.
        if item["kind"] == "decision":
            item = dict(item, topic=db.mac(item["topic"]))
            del item["receipt_id"], item["falsification_conditions"]
        db.execute("INSERT INTO records VALUES (?,?,?)",
                   (item["decision_id"], item["kind"], json.dumps(item, allow_nan=False)))

    def record_decision(self, topic, *, decision_witness_id, forecast_prob, predicted_days=None,
                        falsification_conditions=(), receipt_id=None, grants=None):
        require(isinstance(falsification_conditions, (list, tuple)), "invalid conditions")
        with self._transaction(True) as db:
            empty = not db.execute("SELECT 1 FROM records").fetchone()
            with self._live(self.allow if grants is None else grants, initial=db.fresh and empty) as store:
                item = _issue(store, "decision", [decision_witness_id], topic=topic,
                              forecast_prob=forecast_prob, predicted_days=predicted_days,
                              falsification_conditions=list(falsification_conditions), receipt_id=receipt_id)
                require(all(d["decision_id"] != item["decision_id"] for d, _ in self._load(db, store)),
                        "duplicate decision")
                self._insert(db, item)
        return item

    def record_outcome(self, decision_id, *, succeeded, outcome_witness_id, actual_days=None,
                       missed_premise_witness_ids=(), grants=None):
        require(_digest(decision_id), "invalid decision ID")
        with self._transaction(True) as db, self._live(self.allow if grants is None else grants) as store:
            rows = [(d, o) for d, o in self._load(db, store)
                    if d["decision_id"] == decision_id and d["kind"] != "erased"]
            require(rows and _authorized(store, *rows[0]), "unavailable decision")
            decision, outcome = rows[0]
            require(not outcome, "duplicate outcome")
            require(_open(store, decision), "unavailable decision")
            item = _issue(store, "outcome", [outcome_witness_id, *missed_premise_witness_ids],
                          decision_id=decision_id, succeeded=succeeded, actual_days=actual_days)
            self._insert(db, item)
        return item

    def rebuild(self, envelopes, *, grants, watermark_path=None):
        require(not isinstance(envelopes, (str, bytes, Mapping)), "expected envelopes")
        records = deepcopy(list(envelopes))
        pairs = _pairs(records)
        with self._transaction(True, rebuild=True) as db, self._live(grants, watermark_path) as store:
            require(all(_authorized(store, *pair) for pair in self._load(db, store)), "unauthorized")
            for decision, outcome in pairs:
                require(_authorized(store, decision, outcome), "unauthorized")
                _open(store, decision)
                if outcome:
                    _open(store, outcome)
            db.execute("DELETE FROM records")
            for item in records:
                self._insert(db, item)
            self._load(db, store)
        return dict(registered=len(records), decisions=len(pairs), outcomes=len(records) - len(pairs),
                    head_seq=store.seq, revocation_epoch=store.epoch)

    def calibrate(self, topic=None, *, grants, min_samples=5, watermark_path=None):
        require(_number(min_samples) and min_samples > 0, "invalid sample threshold")
        require(topic is None or _label(topic), "invalid topic")
        try:
            require(self.path.is_file(), "missing projection")
            with self._transaction(True) as db, self._live(grants, watermark_path) as store:
                return _summarize(store, self._load(db, store), db.mac(topic) if topic else None, min_samples)
        except _ERRORS as exc:
            return dict(status="UNVERIFIABLE", reason=_failure(exc)["reason"], recurring_blind_spots=[])
