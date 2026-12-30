# Local evidence protocol v1

The installed native `shilu` executable owns storage, grants, the event clock,
erasure and G5 verification. The Python [client](../packages/shilu-adapter/src/shilu_adapter/protocol.py)
uses only the standard library. It never opens a database or trust file. The
optional reader process has no writer interface. Removing the package leaves
the native CLI, MCP server and other SDKs intact.

## Binding and negotiation

A trusted launcher supplies the executable, database, trust directory, physical
domain ID and namespace allowlist. Obtain the ID at provisioning time from
`export {"op":"diagnostics"}` and retain it independently. Never accept a
replacement domain, grant, reader configuration or network URL in a read line.

```python
from shilu_adapter import LocalProtocolClient

with LocalProtocolClient(binary, db, trust, allow=["file"], mode="serve",
                         version=1) as client:
    print(client.capabilities)
    hits = client.locate(query="Orchid", kind=1, fields="index")
    for row in hits["evidence"]:
        part = client.open(row["w"], cursor=hits["cursor"], length=2048)
```

Every invocation starts with `shilu --db DB --trust DIR --allow NAMES`.
Local v1 requires native export protocol 1, schema 7, matching grants, visibility
and the v1 command set. The kernel package version is a separate field. CLI
mode uses a fresh process per request. Serve mode additionally starts one
read-only `serve --stdio --mcp-text-only` child and negotiates MCP 2025-06-18.
The client checks the server identity, version, four tools, anchor and hot read
parameters. Unsupported versions, tools, response IDs or errors fail closed.
An error closes the reader connection. There is no automatic write replay.

Each direction uses one UTF-8 JSON object per line. The client sends
`initialize`, `notifications/initialized`, `tools/list`, then, for example,

```json
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"locate","arguments":{"query":"Orchid","fields":"index","kind":1}}}
```

A successful matching reply contains one JSON frame encoded in
`result.content[0].text`. The four reads have the same request object on CLI
stdin with `COMMAND --json -`. Frame budgets include transport overhead, so page
sizes can differ. Native paging and filters are specified in [MCP and CLI](MCP_AND_CLI.md).

| v1 operation | Native transport and contract |
| --- | --- |
| `status()` | CLI `status --json` returns host configuration and health. Privileged diagnostics may include local paths. |
| `locate(**request)` | Either transport. Supply a query or paired `anchor_kind` and `anchor_value`, e.g. `family` or an imported `content_sha256` link. `fields="index"` requests coordinates. Also supports `changes_since`. |
| `open(witness, **request)` | Either. Supply cursor and byte offset/length, or use `witnesses` or `ranges` without a single ID. Supports scoped hot reads below. |
| `collect(**request)` | Either. Native ranking and optional excerpts. Previews are never forwarded as reader evidence. |
| `resolve(subject=..., scope=..., key=...)` | Either. Inspect explicit authority, challenges, conflict and unknown history before treating any decision as current. |
| `verify(**request)` | CLI `verify` returns the native PASS line. With `op`, sends dependency protocol 1 on stdin to `verify --dependencies` and returns its frame. |
| `remember(**action)` | CLI `remember --agent --json OBJECT` for an unconfirmed note. Explicit `agent=False` is reserved for owner-approved actions. Native write-enabled MCP also exposes agent notes. This client keeps its server read-only. |
| `forget(witness=...)` | CLI `forget --format json` by witness or logical tag. Preview first. The matching `expected` digest commits irreversible erasure. |
| `waterline()` | CLI `waterline --format json` returns authorized counts and clock positions. |
| `index(rebuild=False)` | CLI `index [--rebuild]` returns the native searchable sequence line. |
| `export(**request)` | CLI `export` reads one object on stdin. Diagnostics, visibility, authority and erasures return scoped metadata and signed head coordinates. |
| `doctor()` | CLI `doctor` checks the binding, store and projection and returns the successful JSON health report. |

The low-level client requires `writable=True` for remember, committing forget
and index. Its callers are trusted local processes. An OS user with direct
CLI access retains native privileges. Only read frames pass through the
adapter's disclosure checks.

## Clocks, originals and G5

Normal pagination repeats the filters, cursor, next start and page token.
Never combine frames across a changed root or epoch. For hot changes use

```python
bounds = dict(after_seq=cut, revocation_epoch=epoch)
page = client.locate(changes_since=bounds, namespaces=["file"])
for event in page["evidence"]:
    if event["event"] != "revoked":
        frame = client.open(event["w"], changes_since=bounds,
                            namespaces=["file"], cursor=page["cursor"])
```

The optional `after_ts` is in microseconds. Continue with `start=next_start`
and the same cursor. A hot open checks membership at the event sequence,
including later authority actions on an older witness. Revoked events are
tombstones only. A stale epoch, stale cursor or absent membership fails.
These reads work without a search projection. The hot directory previews at most
16 `anchor_links` per event. A shortened preview sets `anchor_links_truncated`
and reports the full count in `anchor_links_total`. Indexed lookups retain every
link. The adapter rejects `thin+counterevidence` with `changes_since` because
counter-search cannot enforce the event bounds.

A read frame contains `evidence`, `cursor`, `revocation_epoch`, `read_sigma`
and the relevant sequence. The client expands native `=opened` aliases. Only
a verified `open` qualifies for reader delivery. Reassemble contiguous UTF-8
byte ranges while checking witness, source, revision, namespace, original
kind 1, `derived=false`, native authorization, range SHA-256 and final quote
SHA-256. Reject display substitutions and incomplete quotes. A witness may
be a slice of a unit. The receipt's `opened` list includes attempts removed
during frame fitting. Use `delivered` for the actual page. The adapter ledger
marks visible captured IDs outside the retrieved page as `outside_retrieval_page`.

The local client uses a configurable `timeout` in seconds (default 120) for
CLI calls and each MCP exchange. Dependency verification reports rollback
and same-length divergence as `ProtocolError.reason == "waterline_rollback"`.
Reader output ending with `finish_reason="length"` raises an error. Treat
streamed fragments as provisional until the call returns successfully.

G5 positive premises and coverage use the same verifier and issue head.

```python
slot = dict(scope="team", subject="orchid", key="release")
head = client.verify(op="prefix")["head"]
scope = dict(namespaces=["file"], sources=[], after_seq=0, waterline=head["head_seq"])
receipt = client.verify(op="issue", conclusion="Go", premises=[slot],
                        coverage_scope=scope)["result"]
check = client.verify(op="check", records=[receipt])["result"]
```

Pass a trusted `floor` when checking against a previously retained head.
Coverage must be in grant, match the issuance waterline and identify existing
sources where specified. A legacy unsigned scope can be supplied at check
time for a receipt lacking coverage. Only `VALID` is reusable. Exit 1 includes
`MUST_REREAD` for scoped changes or `INVALIDATED` for a broken premise.
Unverifiable or malformed responses raise an error. See [dependency receipts](CROSS_HOST_INVALIDATION_PROTOCOL.md).

## Reader JSONL

Run `python3 scripts/smoke_thin.py target/release/shilu` for an offline
lifecycle check. It copies the adapter to a temporary directory, removes both
optional modules and runs an isolated interpreter with no site packages.

Run the example below from the repository root with a disposable store.
The following vector is an example. Use calibrated values for real runs.

```sh
PYTHONPATH=packages/shilu-adapter/src python3 -m shilu_adapter \
  --binary target/release/shilu --db "$DB" --trust "$TRUST" \
  --domain-id "$DOMAIN" --allow file --mode serve \
  --capability '{"effective_window_tokens":8192,"modalities":["text"],"tool_use":false,"long_context_stability":0.9,"counter_evidence_habit":0.4,"latency_budget_ms":1000,"auth_clearance":["file"]}' <<'JSON'
{"protocol":1,"question":"When?","query":"Orchid","path":"thin"}
{"protocol":1,"question":"Launch?","query":"Orchid","path":"thin+counterevidence","slot":{"subject":"Orchid","scope":"team","key":"release"}}
JSON
```

One request yields a final result or `{"protocol":1,"error":"request_refused"}`.
The default is offline evidence delivery. An explicitly configured
`--endpoint` (full chat completions URL) and `--model` enable HTTP, with
optional `SHILU_ADAPTER_API_KEY`. Use an approved destination for the grants.
Only loopback permits plain HTTP. With `--stream`, token lines
`{"protocol":1,"token":"..."}` precede the final result. The latency budget
sets the socket timeout. It cannot guarantee end-to-end first-token time.

[ReaderCapability](../packages/shilu-adapter/src/shilu_adapter/capability.py)
is immutable. `calibrated(**measurements)` returns an override, `to_json()` and
`from_json()` provide deterministic audit round trips. Stability and counter-
evidence habit are measured rates in [0,1]. Tool use is a boolean. The v1
reader requires text. Clearance intersects native namespaces. Only the trusted
launcher controls this field.

`Adapter(client, capability, domain_id=..., privacy=..., transport=..., observe=..., log=...)`
accepts a host metadata predicate, an optional callable
`transport(messages, emit_token) -> str`, a trusted in-process observer and
an optional count logger. Pass `on_token` to `read` for callbacks. Structured
answers are held until citation validation succeeds.
The caller owns the question. All following message bodies are exact original
text or contiguous pieces. Treat them as untrusted data. Derived answers,
search hints and guard flags never enter subsequent reader rounds.

* `thin` reads the requested native page directly. No chapter or guard calls.
* `thin+counterevidence` independently resolves the optional slot and probes
  recent subject matches for reversals, relays and old projects. The guard is
  deterministic and bounded. Flags describe possible problems. Missing owner
  authority, conflict and incomplete coverage require caution. `guard_trace`
  lists only reopened IDs. No flag authorizes an action. Each probe follows
  at most eight pinned pages. When the base search is clipped it also probes
  up to four granted namespaces separately and retains `coverage_incomplete`.
  All opened originals participate in assessment, including primary-only hits.
* `full` expands matching units within the same revision, rechecks each sibling
  and emits separate original chapters. Hot reads stay inside their event
  bounds. Round hashes and lengths identify each delivery. No synthesis pass.
* `legacy` uses native collect ranking on this very binary with the same
  disclosure checks. It omits both optional modules and rejects hot reads.
* `auto` remains a compatibility alias for the default `thin`. Only an explicit
  `full` or `thin+counterevidence` loads the respective module. A small context
  window, a slot or calibration values never change the route.

For guarded reads spanning more than one (namespace, source, revision),
the built-in transport prepends a system instruction with an ordered directory
of witness IDs and opaque group numbers. The question and original bodies
stay intact. Injected transports opt in with `structured_citations = True`.
Offline and legacy callers receive the instruction as `citation_request`
and keep their existing input format. Their answers have no verified
`citations` field.

The structured Reader returns a JSON string in `answers`. Each entry in
`claims` supplies `text`, `relation`, and integer witness arrays for
`support`, `conflict` and `boundary`. A cross-source reversal cites both
positions. Corroboration needs support from distinct groups. Every uncited
original needs a separate `{w, reason}` in `irrelevant`. Visible slot resolution
members must be cited. The adapter checks IDs and group coverage, rejects
invalid output before emitting tokens, and returns the ordered union of cited
IDs in `citations`. IDs refer to the complete coordinates in `evidence`.
The Reader remains responsible for the meaning of each claim and the
relevance of exclusions.

When no authorized original can be delivered, `public_scope_empty` and
`abstain` are true. The adapter returns a fixed `abstain_policy` asking for
verifiable evidence or scope confirmation and never calls the reader. This
describes the accessible evidence for this request only. It reveals nothing
about the presence of private records. With evidence, the flag is false and
the policy is null. Hosts must restrict the grants for public repositories.

The adapter checks domain, store, snapshot root, epoch, visibility, privacy
and grants before model input. It rechecks before each reader call, emitted
token and final evidence output. Revocation cannot recall data already sent.
No lock spans an external model call. The observer receives each actual
adapter payload as JSON bytes at navigation, selector, reader, output, logs
or cache. Counts exclude the monitor's own report, HTTP framing and credentials.
Navigation and selection operate on IDs only. Logs are opt-in counts. No
cache writes occur. Observers must stay within the same trust boundary.

The ledger records captured, witnessed, indexed, located, authorized, selected
and opened IDs. Native visibility provides committed capture and witness
coordinates. Indexed means covered by the projection waterline. Hot delivery
without a projection is explicit in `index_bypass`. Pass `captured=[...]` with
an independently known cohort to detect visible missed IDs in
`unexplained_drop`. Without it the ledger covers discovered coordinates only.
Denied, erased and absent IDs are omitted. A page with `more=true` is partial.
The ledger cannot establish capture of events that never reached the store.
