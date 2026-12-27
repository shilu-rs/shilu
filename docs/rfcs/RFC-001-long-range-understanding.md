# RFC 001 · Long-range understanding from verified originals

**Status** — Open for community experiments. No change to default reads.

A question such as “Which constraints survived all six planning sessions?”
can turn on a single exception in a quiet session. A relevance filter can omit
that session even if every surviving quote is genuine. Whole-corpus synthesis
must therefore account for coverage as well as citation accuracy. Target tasks
include MemoryAgentBench (MAB) `Long_Range_Understanding` and BEAM-100K
summarization.

## What failed

Wave 2C screened three readers on the first summarization question from each
of the first 12 BEAM-100K conversations. A protection set used the first
information-extraction question from each of the first four conversations.

| Reader | Synthesis | Exact facts |
|---|---:|---:|
| Existing reader | 1/12 | 4/4 |
| Batch snippet reduction with round-robin selection | 0/12 | 2/4 |
| Coordinate-tree navigation with original rereads | 0/12 | 1/4 |

A related sieve diagnostic reported evidence coverage falling from **83/89 →
60/89 → 31/89** across rounds. These are evidence counts, separate from
question accuracy. The paired pilot report lacks the per-round trace needed
to reproduce that funnel. Coordinates can authenticate a surviving reference,
but a later reread cannot recover a reference already filtered out.

The official 110-question MAB LRU parquet slice was unavailable in the frozen
bundle. The proxy questions had prior exposure and grading lacked an independent
blind judge. These results screen out both implementations for this sample.
They cannot estimate official MAB performance. The pilot delivered zero derived
bytes to the reader. Its 16 tree invalidation trials used a simulated head,
leaving concurrent erasure with a real trust root open for testing.

## Proposed experiment

1. Require explicit `aggregate` opt-in. Leave ordinary exact retrieval unchanged.
   Freeze the authorized snapshot and `revocation_epoch`. Enumerate every
   permitted session and range, including sessions with no keyword hits.
2. At query time, partition the originals into bounded windows. Record visited
   ranges, unresolved gaps and conflicting evidence. Every leaf must be read or
   declared missing. If a budget runs out, disclose incomplete coverage and
   abstain from claims requiring the missing ranges.
3. Merge coverage records hierarchically in memory. Carry original coordinates
   and digests through each merge. Reopen scope-checked originals to substantiate
   each claim, exception and count. Deduplicate overlapping source ranges.
   Intermediate summaries may direct navigation and have zero factual authority.
4. Subscribe to revocation changes and recheck the epoch at reads, merges and
   release. On any change, immediately cancel in-flight work, discard the entire
   ephemeral tree and withhold the response. A retry starts from a fresh grant.
   Never persist generated text or run an LLM on write.

Full coverage increases read latency and input cost. Publish tokens, elapsed
time, peak memory, incomplete runs and coverage per round alongside accuracy.
A limited budget must remain visible to callers.

## Conditions for acceptance

Freeze splits, grading policy, reader, budget and baseline before evaluation.
Use paired questions, independent blinded grading and per-item wins and losses.
All gates must hold together.

- Gain **at least 8 percentage points** net on each of official MAB LRU and
  BEAM summarization. Report the two gains separately, counting abstentions.
- Record **zero regressions** on previously passing exact-retrieval and safety
  cases, including default reads with aggregation disabled.
- Observe **zero** write-time LLM calls and **zero** derived bytes gaining
  factual authority. Inject false intermediate claims and verify their rejection.
- Observe **zero resurrection** under concurrent erasure at every stage and
  after restoring an older snapshot with independent revocation state intact.
  Exercise the real store and inspect both emitted answers and citations.

Contributors can challenge the design with a corpus where a single late
exception changes a global conclusion. Include the expected citations, the
coverage trace and the first stage that lost the exception. Synthetic cases
are welcome. Keep private histories out of submissions.
