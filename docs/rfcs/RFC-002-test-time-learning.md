# RFC 002 · Test-time learning and repeat mistakes

**Status** — Open for community experiments. Two independent decisions.

A reader may infer an unfamiliar label system from examples in one session
and still repeat a corrected mistake next week. Conversely, a stored lesson
can appear useful by overriding a newer exception. We propose separate tests
for these two capabilities. Neither path may turn a learned rule into an
instruction, execute an action or require a write-time LLM.

## 4A · In-session task-rule induction

MemoryAgentBench (MAB) `Test_Time_Learning` includes five classification tasks
scored by exact match and movie recommendation scored by `Recall@5`. A reader
must infer the task from the examples available at query time. Memorizing the
names of labels gives little evidence of induction.

### What failed

The official TTL slice was unavailable in the frozen Wave 2C bundle. A LoCoMo
proxy supplied 885 QA examples from the first six conversations and tested the
first question per category in each of the last four. The whole-context reader
and the example-pair reader each scored **10/16** exact matches, with zero paired
wins and zero losses. Each passed **4/4** out-of-domain controls.

Static shortest-first bucketing compressed the context without selecting
query-conditioned boundary cases or counterexamples. This is a plausible
explanation for the zero gain. The pilot did not isolate causality. Questions
had prior exposure, independent blind evaluation was unavailable and the proxy
did not test recommendation. Four controls cannot establish a low false-trigger
rate.

### Candidate and gates

Select close examples on opposite sides of the suspected boundary. Include
contradictions and an example that would falsify the inferred rule. Reopen the
original examples under the current grant, predict once, then discard the rule.
Compare against whole-context and shortest-first readers under a frozen budget.

- Require **at least +8 percentage points** net on official MAB TTL against
  the preregistered baseline. Publish all five exact-match results and movie
  `Recall@5` separately with the official aggregation procedure.
- Repeat with random label permutations, shuffled examples and held-out
  conversations. Remap predictions before scoring. Reject gains explained by
  answer leakage, fixed label names, position or duplicate examples.
- Require **zero increase** in false positives on independent negative controls,
  including unrelated tasks and examples that contradict the apparent rule.

## 4B · Cross-session self-correction

A correction such as “use weekday delivery for this contract” can be revoked
or superseded before the next order. A stale lesson card may suppress the very
reread needed to discover that change. A separate local drift observation
reported **0/48** under stale-card reliance. The paired pilot
contains no independent 48-case trace or private validation set. Treat this
as a failure scenario to reproduce, with no inference about official TTL or
the frequency of real-world mistakes.

Persist only a scoped pointer to an explicit original correction and its
dependencies. On a later candidate match, reopen the correction, current
decision and counterevidence. Check scope, supersession and `revocation_epoch`
before presenting a suggestion. Drop pending suggestions and invalidate stale
pointers immediately on epoch drift. Abstain when originals cannot be reopened.
The user retains control of every action.

### Independent gates

Freeze recurring mistake types, matching opportunities and negative cases
before testing. Split by task or conversation to prevent near-duplicate trials.
Compare the same opportunities with the existing reader and a conditioned-rule
baseline that already checks the current context.

- Reduce the repeat-mistake rate by **at least 30% relative** to the existing
  reader. Use repeated errors divided by eligible recurrence opportunities.
  A zero baseline rate leaves this gate unproven.
- Improve correct handling by **at least 5 percentage points** over conditioned
  rules on the same opportunities. Count missed necessary corrections as errors.
- Trigger on **at most 3%** of **at least 99 independent negative controls**.
  Report the numerator, denominator and uncertainty. At 99 controls, three
  false triggers already exceed the threshold.
- Require immediate invalidation on epoch changes, **zero** stale releases after
  erasure or backup restore, and **zero auto-execution**. Race revocation against
  selection, rereading and final presentation.

Please submit synthetic correction histories with one positive recurrence,
one near miss and one later reversal. Publish paired outcomes, false triggers
and read costs separately for each track. Passing one track cannot qualify
the other.
