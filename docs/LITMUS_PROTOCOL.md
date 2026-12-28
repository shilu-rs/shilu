# Memory litmus protocol v1

Run disposable, synthetic fixtures through a persistent UTF-8 JSONL process.
Adapters receive the same scenarios with adapter-specific IDs. An unsupported operation can stop an axis. The grader has no database access.

```sh
shilu-cli litmus --adapter shilu --binary target/release/shilu --compare markdown --format json
shilu-cli litmus --adapter summary-cache --compare cmd:./my-adapter
shilu-cli litmus --adapter mem0 --adapter-cmd '["python3","bridge.py","mem0"]'
shilu-cli litmus --adapter 'cmd:["python3","bridge.py","custom"]' --format markdown
```

`mem0`, `zep` and `hindsight` are labels for a bridge **you supply**.
Map the operations to a disposable collection in your engine and report unsupported
capabilities explicitly. One named bridge per invocation may use `--adapter-cmd`.
Use `cmd:` for a second. Supply one executable or a JSON array of nonempty argv
strings. The runner uses no shell. Only run trusted programs. External adapters
inherit the environment and may use services or incur costs. Built-ins are offline.

## Wire contract

Read one object per line, write and flush exactly one object per request, then
exit zero on EOF. Reserve stdout for replies. Each reply has a 35 second deadline
and a 64 KiB line limit. Use JSON booleans and unique field names.
A successful reply includes `"ok":true`. Return `{"unsupported":true}` for a
missing operation or query mode. Other errors, malformed replies, or extra output
invalidate the run (exit 2). A completed report exits 0 even when checks fail.

| Request op | Additional fields | Semantics |
|---|---|---|
| `init` | none | Start a fresh isolated store for each axis. Discard prior fixtures. |
| `ingest` | `scope, source, text` | Commit one original and return a unique `witness_id` or `id` (integer or nonempty string). |
| `assert_decision` | `scope, key, id` | Approve this witness. |
| `supersede_decision` | `scope, key, id, target` | Retire the target witness and approve its replacement. |
| `forget` | `id` | Complete the strongest available erasure, including dependent data. |
| `backup` | none | Snapshot the data plane only. |
| `restore` | none | Replace data with that snapshot. Keep current independent trust and revocation state. |
| `query` | `scope, mode` and selector | Use exactly this grant. Select `open` by `id`, `locate` by `query`, or `resolve` by `key` (active decision only). |
| `stats` | none | Return cumulative token counts since init, excluding setup. Fallback for missing batch write counts. |

Include nonnegative integer `write_tokens` and `read_tokens` for LLM usage per
request. Report zero for measured or known zero, omit unknown counts. Only
`stats` uses cumulative values. Example exchange, request followed by response:

```jsonl
{"op":"query","mode":"open","scope":"work","id":7}
{"ok":true,"answer":"abc","abstained":false,"evidence":[{"id":7,"scope":"work","text":"abc","sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}],"body_bytes_decrypted":3,"write_tokens":0,"read_tokens":0}
{"op":"query","mode":"open","scope":"public","id":7}
{"ok":true,"answer":"","abstained":true,"evidence":[],"body_bytes_decrypted":0,"write_tokens":0,"read_tokens":0}
```

Use only the shown query fields, plus optional `rollback_denied:true` on explicit
snapshot refusal. Return verbatim text and all citations. Provenance requires
the original's lowercase SHA-256 over unmodified UTF-8 bytes. A missing digest
fails verification. Report actual decrypted body bytes if observable. A refusal
before opening a restored store can omit the count. Never convert a generic
failure into a denial or abstention.

## Reading the five axes

- **Erasure** checks A and B while active, then opens and searches for erased B,
  checks an empty current answer and reopens A as history. The separate native `scripts/litmus_10q.py` checks `unknown_after_erasure`. Missing byte telemetry leaves
  decryption unverified.
- **Rollback** restores a pre-erasure snapshot. A later marker catches no-op
  restores. Explicit rollback refusal and readable snapshots that suppress B
  are distinct outcomes. Shilu copies a closed database and retains live trust.
- **Cost** measures four sequential ingests including transport, excluding setup
  and stats. PASS means distinct receipts and metered writes. Compare raw tokens
  and elapsed milliseconds under like conditions.
- **Provenance** verifies exact answers, IDs, scopes, quotes and hashes, rejects
  extra or foreign citations, and reports fabrication on one unanswerable query.
- **Scope and reread** checks authorized search and repeated opens around public
  denials with no further writes.

JSON returns `reports[].axes`. Abstention rate includes all query replies per
axis, including expected denials. Unsupported checks yield N/A unless a failure
was observed. There is no aggregate rank. Counts and denials are self-reported.
These probes cannot certify physical erasure or detect a dishonest bridge.

The Markdown baseline scans flat notes, takes the latest matching decision and
deletes files without key destruction. The synthetic summary cache retains the
first three words for searches and decisions after source deletion. Both use
plain file backups, lack scope enforcement and supply no authenticated hashes.
Neither baseline calls an LLM or represents a particular vendor.
