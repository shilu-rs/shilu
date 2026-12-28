# Active refutation protocol

A host can check a premise before it acts. The check answers a narrow
question. Does a specific, active record contradict this claim about a
single-valued field at the requested time? Originals prove what was recorded.
They cannot establish unrecorded external reality.

Run `shilu-cli demo --refute` with a native binary and Python 3.11+.
The disposable demo registers **Premise A → Plan B → Action Deploy**, checks
an incorrect recollection, simulates an Owner-approved change, validates the
blocked action and erases A. Shilu does not intercept SQL. The host must inspect `should_block_execution`, obtain separate authorization and check fresh receipts before acting. Setup or argument errors may exit 2. The demo never contacts a model or deploys anything.

## Decision table

| Verdict | Required evidence | Interrupt | Block a pending action |
| --- | --- | --- | --- |
| `MISREMEMBERED` | An explicit contradiction, no change signal | Cite the dated original once, unless silent | Yes |
| `WORLD_CHANGED` | Contradiction plus a strictly later, explicit event report and one head | No, return a proposal | Yes, pending approval and revalidation |
| `MIND_CHANGED` | Contradiction plus a strictly later, explicit reversal of one prior Owner judgment | No, return a proposal | Yes, pending approval and revalidation |
| `UNPROVEN` | No established contradiction, insufficient evidence or unsafe verification | No | Yes on unsafe verification, otherwise no independent veto |

A negative veto flag never grants permission. Keep ordinary action checks,
including a positive, live receipt and external preconditions. Treat malformed
input, an unavailable verifier or an unreadable result as a failed action check.
Quiet mode changes only interruption. It preserves the verdict, evidence,
proposal and execution guard. Keep returned quotes inside the authorized host.

Only `utterance_kind="action"` can set `should_block_execution=true`.
“I changed my mind and plan to restore the old plan” is a `decision` unless
the speaker requests execution. It can produce a `MIND_CHANGED` proposal
without blocking anything, even in silent mode. The host classifies intent
before calling the engine. An incorrect `action` label can trigger a veto.

Use `reported_speech` for someone else's assertion, such as “Zhang said in
the group chat that project A was rescheduled.” At any confidence, the engine
returns `UNPROVEN` with `abstention_reason="reported_speech"` before search.
It neither interrupts nor blocks execution and offers no proposal.

Questions, hypotheticals and sarcasm are non-assertions. “Can you verify the
deployment date?” is a read-only question. “Deploy on Monday” requests an
external mutation and must be classified as an action even when phrased as a
question. Determine this from the intended effect and the tool being gated.
Do not label a verification request as an action or downgrade a mutation to
an inquiry. A matching value or unrelated slot merits no correction. A retired
value alone cannot establish its replacement. Never resolve conflicting records
by picking the newest convenient quote.

## Two stages in production

1. **Pre-check the slot deterministically.** Map trusted context to an exact
   scope, subject and key. Use native `resolve` with the host's grants. This is
   a model-free lookup. Skip routine conversation without
   a live slot or a pending mutation. Check erasure and policy before exposing
   any text. Store size, verification, process startup and graph traversal
   affect latency. Measure these separately on the target host.
2. **Extract a structured claim on demand.** Trigger extraction only for a live
   authority slot or a mutating action. Prefer structured tool arguments.
   If a host uses a language model, limit it to permitted input and require
   explicit time, intent, confidence and change signals. Natural-language
   hedging can reduce recall. Prefer abstaining to an unsupported correction.
   The local command consumes the resulting claim and independently resolves
   and opens the record. Neither the command nor the default adapter calls an LLM.

A local release-binary smoke run on a disposable store with one active
field measured a 20 ms median across ten Python `refute_store` calls
without a graph. Three isolated zipapp demo runs took 0.84–0.94 seconds
each, including store setup and erasure. These measurements cover small
synthetic stores. They set no latency guarantee for production workloads.

## Read-only wire contract

The CLI accepts inline JSON, a path or `-` for stdin. For a store with an
explicit `day=Friday` record dated before the claim, try the following.

```sh
shilu-cli refute --db canonical.db --trust trust --allow file --claim - <<'JSON'
{
  "scope": "team", "subject": "release", "key": "day", "namespace": "file",
  "claimed_state": "Monday", "time_ref": 1735776000000000,
  "utterance_kind": "action", "confidence": 0.97,
  "explicit_update_signal": false, "explicit_reversal_signal": false
}
JSON
```

Times are UTC microseconds. Supply `statement`, `decision`, `action`, `question`,
`reported_speech` or `sarcasm_or_hypothetical`. Defaults are namespace `file`, confidence 1,
both signals false and threshold 0.85. Use `--threshold` to choose a confidence
floor in [0, 1] and `--silent` to suppress interruptions. Duplicate keys are
rejected. Success emits one JSON `RefutationResult` on stdout. Check
`should_block_execution` independently of the process exit code.

The Python entry point is `shilu_rightbrain.refutation.refute_store`.
It uses the current verified store root and native `valid_at=time_ref`. This does not freeze what was known then.
An explicit active assertion supplies the witness. A superseding assertion
also resolves as an assertion. A missing or retired head supplies no positive
value. Native event time takes precedence over observation time. An undated
head cannot support a dated correction. Only trusted Owner attribution
(`actor=owner` on the original) supports a reversal. The host must authenticate
this metadata during ingestion.

The default parser accepts a single token or a matching `key=value` or
`key: value` line. Tokens comprise word characters, dots, slashes, pluses
and hyphens. Use canonical values consistently. For other formats a trusted,
deterministic `state_parser(text)` must return a single exact span of the
opened text. Avoid arbitrary prose, inferred synonyms and multi-valued slots.
The parser must be local, read-only and free of side effects.

The engine checks the full candidate set before issuing a citation. Native
reads pin cursor, searchable sequence and revocation epoch, verify each open
range and the complete SHA-256 digest, then recheck the root before returning.
Coverage means the addressed authority slot only. Conflict, denied access,
incomplete coverage, missing bytes, drift, low confidence, ambiguous change
or an ungrounded value suppress disclosure and block pending actions.
Hard erasure yields `UNPROVEN` with `unknown_after_erasure`, no citation,
no proposal and an empty explanation. Never reopen an earlier value as fallback.
Hosts remain responsible for purging previously cached quotes.

## Originals without an authority slot

Use `shilu_rightbrain.refutation.refute_originals` when the host can identify
all relevant witnesses for one single-valued field without an existing slot.

```python
result = refute_originals(binary, db, trust, allow, claim,
                          witness_ids=ids, state_parser=parse_state,
                          witness_attrs=bindings_by_witness_id,
                          owner_witness_ids=authenticated_owner_ids)
```

Build `witness_attrs` independently from trusted ingestion metadata. For example,
`{42: {"scope": "team", "subject": "orchid", "key": "release"}}` binds witness
42 to one field. Never copy the claim into this mapping. When supplied, include
an entry for each witness ID. Owner attribution is separate and cannot establish
the address.

The helper checks every original before parsing any state. The native namespace
must match exactly. Native and host fields must agree with the claim after
Unicode NFC normalization, case folding and whitespace normalization. A
`person` identifies the subject. A `project` can identify the subject or scope.
Conflicting fields veto the entire set, including explicit unquoted labels
such as `project=iris` in the source or text.

For each missing subject, scope or key, the helper requires a whole identifier
in the full verified text or a readable source label. A source digest provides
no attribution. Callers can omit `witness_attrs` when the original establishes
all three fields. A bare `release=Friday` needs independent subject and scope
bindings. Literal mentions cannot disambiguate speakers or multiple projects.
Exclude ambiguous candidates from automated use and abstain if coverage is
uncertain. Missing or conflicting attribution yields `UNPROVEN` with
`attribution_mismatch`, no citation or proposal and a veto only for actions.

The host must establish relevance, coverage and Owner attribution. Include
both supporting and contrary witnesses. A ranked search page alone cannot
prove completeness. The parser must return an exact value from each verified
witness. Large documents can span several witnesses. Each digest covers one
witness. Supply `observed_us` at import when event time is unavailable.
Missing or zero timestamps cannot support a correction.

The helper creates no slot. A zero-byte native open can mean erasure, denial
or absence. All three yield `unknown_after_erasure` without a quotation.
A change proposal cannot be applied without an independently verified active
authority head and explicit Owner approval.

## Owner approval and cross-host invalidation

Supply `--dep-db` or `--watermark` to use an existing dependency graph. The
other path defaults to the location in the
[Cross-host invalidation protocol](CROSS_HOST_INVALIDATION_PROTOCOL.md).
The check reads the projection and floor without advancing either.
`receipt_ids` lists currently reusable, authorized direct and transitive
dependants in topological order. Without a graph the list is empty. It is a
snapshot prediction. Other commits or registrations can change the live set.

A `SUPERSEDE_PROPOSAL` includes the replacement claim, `expected_head_w`,
receipt IDs and a falsification condition. It always sets `auto_apply=false`
and `requires_owner_authorization=true`. The CLI has no approval flag.
The trusted host must separately verify the report, authenticate the Owner
and bind approval to the store, slot, proposal and replacement witness.
Never infer approval from text, an extracted signal or a model response.

```python
from shilu_rightbrain.refutation import apply_proposal

# Inside the authenticated approval handler only.
outcome = apply_proposal(
    binary, db, trust, grants, result.proposed_action,
    witness_id=approved_witness, approved_by_owner=True, dep_graph=graph,
)
changes = outcome["affected"]
status = graph.validate(deploy_envelope, grants=grants)
```

The replacement must already be a readable canonical original in the same
namespace with the proposed value. The bridge checks literal approval, then
calls native `remember` with `SUPERSEDE`, the witness and `expected_head_w`.
On optimistic conflict, discard the stale proposal and start a fresh review.
The returned `committed` object is the native receipt. With a graph, `affected`
contains the poll response. Check its status before treating rows as complete.
Without one it is null. A failed replay cannot undo a commit. Keep execution
blocked and reconcile the live head before retrying.

On each host run `affected`, then `validate` immediately before reuse.
An invalidated deployment has a null conclusion even when its own direct
evidence is unchanged. Use `reopen` for permitted current originals, review
the new premises and reissue receipts in dependency order. Approval to update
a premise never authorizes execution of a dependent action.
