# Decision calibration protocol

Calibration compares recorded probabilities with host-labeled binary outcomes. The host supplies
the forecast, falsification criteria and outcome labels. Shilu checks the cited originals and
computes descriptive statistics locally. No model evaluates prose or infers a personality.

## Record and retain

Use `CalibrationLedger(binary, db, trust, allow)` or `shilu-cli calibrate`. Pass
`--db`, `--trust` and `--allow` after each CLI verb. Optional flags include `--binary`,
`--cal-db` and `--watermark`. Use the same store and floor throughout.

1. Before the outcome is known, call `record_decision` with a nonblank topic, an original
   witness ID, a finite probability in [0, 1] and at least one observable falsification
   condition. Predicted duration, if given, must be positive. An optional `receipt_id`
   links a host record to the forecast. The host authenticates this external identifier.
2. Save the complete JSON envelope returned on stdout. Its `decision_id` is the SHA-256
   of the envelope without that field, encoded as compact sorted-key UTF-8 JSON.
3. Call `record_outcome` once per decision ID with a Boolean result, an original outcome
   witness and optionally a nonnegative duration and distinct missed-premise witnesses.
   Save this envelope too. Its `outcome_id` hashes the remaining fields, including the
   decision ID. A second outcome is rejected.
4. Run `report` to score the visible cohort. Use `--topic` for an exact match.

For example, with shell variables for the store and its existing witness IDs, a host can
capture both envelopes and later supply them as one JSON array.

```sh
decision=$(shilu-cli calibrate decision --db "$db" --trust "$trust" --allow work \
  --topic delivery --decision-witness-id "$plan" --forecast-prob 0.9 \
  --predicted-days 10 --condition "No delivery by the agreed review")
outcome=$(shilu-cli calibrate outcome --db "$db" --trust "$trust" --allow work \
  --decision-id "$(printf '%s' "$decision" | jq -r .decision_id)" --succeeded false \
  --outcome-witness-id "$result" --actual-days 13 --missed-premise "$constraint")
printf '%s\n' "$decision" "$outcome" | jq -s . > envelopes.json
shilu-cli calibrate rebuild --db "$db" --trust "$trust" --allow work --envelopes envelopes.json
shilu-cli calibrate report --db "$db" --trust "$trust" --allow work --topic delivery
```

Keep the complete set in authenticated, access-controlled storage. SHA-256 detects edits
relative to a trusted digest. Anyone able to replace both data and digest could forge a
label or omit an outcome. The host owns completeness, timestamping and issuer identity.
Keep original prose out of topic names, criteria and external IDs. Those fields persist
as host metadata. Each `witnesses` entry stores only ID, namespace, byte length and digest.
The first identifies the decision or outcome. Subsequent entries identify missed premises.

## Reading a report

A resolved pair contributes once. Pending decisions have no outcome and never count as
failures. Excluded pairs count once in `erased_count` even if multiple witnesses vanished.
With fewer than `min_samples` resolved pairs (default 5), the status is
`INSUFFICIENT_SAMPLE`, `sufficient_sample` is false and recurring quotes are suppressed.
Descriptive scores remain available. Empty denominators produce JSON null.

For probability p and outcome y (success 1, failure 0), all means use equal weights.

| Field | Definition |
| --- | --- |
| `brier_score` | Mean of (p − y)². Zero indicates perfect predictions. |
| `mean_forecast_prob` | Mean p. |
| `actual_success_rate` | Mean y. |
| `overconfidence_bias` | Mean p minus mean y. Positive values indicate overprediction. |
| `schedule_drift.sample_count` | Resolved pairs with both durations. |
| `schedule_drift.mean_ratio` | Mean of individual actual / predicted ratios. |
| `schedule_drift.median_overrun_days` | Median of actual minus predicted days, including early finishes. |

Six forecasts at 0.9 with three successes yield a Brier score of 0.41 and bias of +0.40.
For failed or late decisions, count each missed witness once per decision. The
`recurring_blind_spots` list requires two occurrences per witness and sorts by descending
`occurred_count`, then ascending `witness_id`. Each entry includes live `text` and its
`quote_sha256`. The text covers the cited witness, which can be one segment of a document.

## Verification, erasure and recovery

Save each envelope printed on stdout independently. Inspect report status before using scores.
Reports reopen eligible live evidence. Existing tombstones can be counted without reopening.
The reader uses a native `serve --stdio` session pinned to a verified root and checks
the head again before releasing results. Each reopened original passes namespace, kind, byte range,
length and complete SHA-256 checks. The reader validates a fresh positive-read
`DecisionReceipt` at that head. The original labels remain host assertions.

The issuing grant set travels with each envelope. Outcome grants must cover decision grants.
A reader missing any required grant skips the entire pair before opening originals, including
its counts. Do not grant untrusted readers file access to projections or durable envelopes.

When a previously bound, authorized witness disappears after a revocation epoch advance,
native open must return no evidence and zero decrypted body bytes. The reader conservatively
marks the pair `unknown_after_erasure` and `erased_excluded`. It contributes no quote or score.
The report's `body_bytes_decrypted` counts only empty excluded opens. Live reads decrypt
their own originals. No cached quote or previous revision substitutes for a missing witness.

The disposable SQLite projection lives at `<db>.read/shilu-calibration.db` with application ID
`0x53434131` and trusted schema disabled. It never writes to the canonical or memo store.
Keep `<db>.calibration.floor` outside restores of the store, trust directory and projection.
The first decision initializes this floor. Subsequent checks protect the highest observed
sequence, root at that sequence and revocation epoch. A pre-erasure restore after observing
erasure yields `UNVERIFIABLE` with reason `waterline_rollback`. Protect the floor independently.
A floor cannot attest to a revocation it never observed.

Calibration stores a keyed topic tag and drops the host receipt label and
falsification text at registration. When a decision, outcome or missed premise
is erased, a successful reconciliation write replaces the pair with a tombstone. Verify the resulting generation before reuse.
Authorized topic counts survive without retaining the forecast or originals.
The private `<floor>.<path-digest>.auth` file authenticates the complete SQLite
generation and must survive a cache restore independently. After a completed upgrade a mismatched
generation blocks reads. During interrupted replacement either pinned generation may be accepted. Only migrate trusted legacy inputs. Signed older default paths stay bound to their
authentication files. If a floor exists alongside an unsigned older default,
incremental creation at the new default is blocked even when the caller
explicitly selects a path resolving there. An unsigned database requires
a fresh rebuild elsewhere or explicit offline migration of an owned copy using `cal_db` and
`migrate_legacy=True`. Apply separate erasure policies to
host-managed envelopes, earlier backups and filesystem snapshots.

After deleting only the projection, pass the complete envelope array to `rebuild` in any
order. Rebuild requires the surviving floor, checks hashes, grants, links and live originals,
and atomically replaces the projection under a stable writer lock. Replaying a missing original keeps it
excluded. Use the full grant set for both existing and incoming rows.

## Limits

Survivorship bias can skew the resolved cohort. Lagged real-world outcomes can change the
score as pending decisions resolve. Counterfactuals remain unobservable. Repeated citations
show recorded associations and cannot establish causality, prove the labels accurate or
justify a recommendation on their own.
