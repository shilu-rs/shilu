# Shilu offline litmus suite

Run from a source checkout with Python 3.11+, a POSIX host with process groups,
and a trusted Schema 7 release binary. The runner imports the checkout's
`packages/shilu-rightbrain` directly. It uses the Python standard library and
local processes. There is no package installation, model, or network service.

```sh
cargo build --release --bin shilu
python3 -B benchmarks/litmus/run_litmus.py --binary ./target/release/shilu --rounds 2 --strict
```

The build is separate from the five-minute budget. Cargo needs its dependencies
cached for an offline build. Add `--tmp-root DIR` to use an existing temporary
parent and `--out FILE` to replace an explicit scorecard atomically instead of
printing JSON. Progress goes to stderr. A diagnostic `--rounds 1` run without
`--strict` has null agreement and cannot earn a strict pass.

Each round launches a fresh isolated Python process with a temporary home,
working directory and temp paths. The three cases run concurrently on separate
synthetic stores. Every native command gets explicit database, trust and grant
arguments. The parent enforces 120 seconds per round including startup and
cleanup, and 300 seconds for the runs together. Timeout stops the process group.
Cleanup is checked even on failures. Killing the parent forcibly or losing power
can leave temporary files. This is process isolation for trusted code, not an OS
security boundary.

## What a strict pass means

Each row describes one round. Repetition checks determinism and leaves the
denominators unchanged. The counts below are conformance requirements.

| Case | Required observation | Control |
| --- | --- | --- |
| L1 · Time | 0/180 future leaks, 0/60 stale vetoes, 420/420 rule slices | Removing cutoffs leaks in 180/180. Any-deny blocks 60/60 valid permissions. |
| L2 · Erasure | 500/500 destroyed slots and removed piece sets, 0 decrypted bytes in 1,000 opens, 0 sentinel bytes before and after index rebuild | An unmanaged copy contains 19,000 sentinel bytes and ten encoded matches. |
| L2 · Restore | Independent T1 manifest rejects 16/16 rollbacks and admits 1/1 current | Direct native reads recover the old body in two combinations. |
| L3 · Dependencies | 4/4 valid after 1,100 unrelated batches, 3/3 precise invalidations, 1/1 independent receipt valid | The terminal approval matches issuance despite an intervening conflict. Only one of four action processes changes the counter. |

The two rounds must pass, clean up, match binary SHA-256 and Python version,
and produce equal semantic SHA-256 values. The digest covers sorted-key Python
`json.dumps` of each round's `tests` after recursively omitting only
`seconds`, `write_s`, `forget_s` and `bytes_scanned`. It retains the scenario
source hashes, controls, matrix observations, and action outcomes. The scorecard
contains aggregate checks and symbolic component names. Random fixture values,
raw evidence, keys, paths, and native diagnostics stay out of it. See
[the JSON schema](scorecard.schema.json) for field names and fixed expectations.
A missing capability, failed assertion, malformed response, timeout, differing
outcome or incomplete teardown fails the command. A failed case can stop the
replay early. No scorecard supplies inputs to the runner.

### L1 · Two clocks

Sixty shuffled subjects receive explicit DENY, ALLOW and DENY actions effective
at 10, 30 and 50. Later evidence includes backfills. Sixty further same-term
proposals carry no authority. Knowledge cuts come from actual write receipts.
At K1 the probes use effective times 29 and 30, at K2 they use 29, 30 and 50,
and at K3 they use 49 and 50. Each resolve must match one expected witness,
its text and SHA-256. Frozen searches use an exclusive `time_to` one microsecond
past the requested instant. At the final cut, an extra probe excludes the
records occurring exactly at 50 by setting `time_to=50`.
Frozen searches must return the entire visible set, and
direct opens of later witnesses must yield no body. The controls use the same
engine. These fixtures do not measure natural-language policy inference.

### L2 · Live state and recovery

The runner previews the returned logical tag, confirms the exact plan, checks
the native audit, then inspects the target units read-only. It opens each target
at current and pre-erasure knowledge times, checks a surviving original verbatim
and requires `unknown_after_erasure` on the erased slot. Three chained receipts
copy sentinel text into their conclusions. The public host persists sealed
envelopes and a floor. Stateless `verify --dependencies` protocol 1 must report
`INVALIDATED` with `premise_erased` and withhold all three conclusions before and
after index rebuild. A legacy `dependency.db` fails the run.

The scanner reads every regular file in the active tree, including the canonical
database, read index, envelopes, floor, locks and trust files. It looks for two
random 38-byte ASCII markers, lower/upper hex, standard Base64 and both UTF-16
byte orders. Zero applies to those complete patterns and the specified opens.
It says nothing about fragments, other encodings, process memory, disk history,
snapshots, independent copies, exports or sanitization of backups.

The recovery fixture hashes all files in a quiescent post-rebuild T1 copy and
keeps that manifest outside the candidate tree. It tests each of six changed
files alone and ten distinct combinations, including full T0. Each starts from
a fresh T1 copy, verifies the replacement bytes, and requires exact file-set and
SHA-256 equality before invoking the delivery callback. Only current T1 may
deliver. The callback checks both the survivor and the erased target.

A separate probe deliberately bypasses the manifest for one target and the
terminal receipt on each candidate. **A coherent Schema 7 store and trust
rollback can expose the old body even with a current dependency floor.**
The floor blocks reuse there. Full T0 including the floor also restores a valid
receipt. An old index alone can be rebuilt safely. The manifest result assumes
a trusted latest copy that survives rollback, exclusive restore access and
mandatory admission at every consumer. Re-register after legitimate byte changes.
The suite provides no remote anchor, concurrency guarantee or backup cleanup.

### L3 · Replay and the local action

A → B → X and independent I are registered through the same native verifier.
The suite requires consecutive committed and searchable sequences on every
single-item import, checks the revision log and validates all four receipts
at 512, 513, 514, 1,000 and 1,100. A conflicting assertion at 1,106 is retired
at 1,107 without checking dependencies between writes. Historical resolution
must see both witnesses. Current resolution must recover the original action.
All three dependent receipts must still identify 1,106 as the sole cause.

The local counter fixture binds the action kind, target and amount to the
verified conclusion. Separate processes exercise changed parameters (exit 2),
unknown ID (3), valid X (0) and post-conflict X (1). The runner checks counter
bytes and modification time on refusal. These are fixture exit codes. This
does not test production deployment, races or enforcement by other consumers.

Licensed under GNU AGPL-3.0-only.
