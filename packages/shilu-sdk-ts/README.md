# Shilu for Node.js

ESM with Node 22.18+. Use a verified distribution for your platform or build from this checkout.
Install the matching native executable separately.
For 0.4.1 record both package and native SHA-256, tag, commit and platform.
Check `shilu --version` and `verify --dependencies` protocol 1 with a minimal PATH.
The native release workflow does not distribute SDKs or optional platform packages.

```ts
import { Memory } from "shilu";
const m = new Memory("./memory");
const r = m.ingest("Project Orchid launches Friday.", { namespace: "file", source: "plan-a" });
const a = await m.read("When does Orchid launch?");
if (!m.verify(a)) throw new Error("Unverified evidence");
```

The constructor initializes `canonical.db` and `trust/` for runtime use. Set
`{ allow: ["file", "clip"] }` to customize those default namespace grants.
Resolution checks `options.binary`, `SHILU_BINARY`, PATH and the user’s
`.local/bin/shilu` (with `.exe` on Windows). Run `npm run build` from source.
The original synchronous methods block the event loop. For repeated reads
use a read-only asynchronous session and close it in a finally block.

```ts
const session = m.openSession();
try {
  const page = await session.collect("Orchid");
  console.log(page.evidence.length);
} finally {
  await session.close();
}
```

Preserve the latest trust state, host floors and projection authentication files
independently of database restores. Quarantine restores of unknown freshness.
Rolling everything back together can expose old data.

## Originals and readers

The SDK exposes `collect`, `locate`, `open` and
`resolve` directly. Its `read` helper uses one search page and does not certify
coverage. Use native frames and continuation fields for exhaustive review.

`read` returns a Promise. It looks up one page of text witnesses, reopens
the originals at that cursor, checks their range and full SHA-256 hashes
and returns joined text with evidence and numeric witness citations.

```ts
const answer = await m.read("When does Orchid launch?", {
  namespaces: ["file"],
  reader: async (question, evidence) => ({
    text: evidence[0].text, citations: [evidence[0].w]
  })
});
```

A string or object with `text` or `answer` cites all supplied witnesses
by default. Explicit IDs must be unique and present. Empty results skip
the reader and fail verification. `verifyStore()` checks the native store.
`verify(answer)` additionally reopens each citation at the verified root
and checks the exact bytes, digest, namespace, source and revision. It
cannot establish the truth of a reader's prose or detect edits to that
prose. Treat originals as untrusted data. External readers receive their
contents and the question.

`locate(query, options)`, `open(witness, options)` and
`resolve(subject, { scope, key })` return native JSON frames. To record a
decision with explicit Owner approval, call `confirm({ subject, scope, key, text })`. To supersede it,
use the same slot and `{ witness: next.witness, op: "SUPERSEDE", target: old.action }`.
Native `remember --json` uses process arguments. For sensitive content use
`ingest` over stdin and pass only the witness ID to `confirm`.

Use `remember` for ordinary agent notes. Their authority is zero and they
cannot authorize an action. Use `confirm` only after explicit Owner approval.
The `diagnostics` property reports the binary, version, store and capabilities.

## Erasure

Zero body bytes refers only to reopens of the listed witnesses. Check interrupted
rebuilds, host caches, exports and backups separately.

```ts
const plan = m.forgetPreview(r.logical);
// Review target_count and approve this exact plan before continuing.
const receipt = m.forgetConfirm(r.logical, plan.plan);
if (receipt.bytes_decryptable !== 0 || m.verify(a)) throw new Error("Check erasure");
```

Confirmation is irreversible. The SDK checks the JSON erasure receipt against
the store heads and counts, then opens only the erased witnesses to verify
zero decrypted bytes. Native store audits can still scale with store size.
Concurrent writes or inaccessible witnesses can prevent proof. An error saying erasure
committed means the write succeeded and proof is incomplete. Copies already
exported to readers or in-memory answers remain with their recipients.

## Integrations

`m.mcpConfig()` returns the native read-only stdio server's `command` and
`args`. Import `openaiTools`, `anthropicTools` or `vercelTools` from
`shilu/adapters` for JSON definitions of locate, open and resolve. Bind
execution to your scoped instance. With Vercel AI SDK, wrap each raw
`inputSchema` in the framework's `jsonSchema()` helper.

## Receipt checks

Use `checkReceipt` for a single decision and `validateChain` with the complete, authenticated
envelope set and host-maintained floor for a dependency chain. Both verify
the original prefix and use the matching native executable for sparse replay.
Only intervening batches touching the premise count toward the 512-batch bound.
A withdrawn conflict still invalidates the decision. Missing proof blocks reuse.
Registered envelopes require the current `dependency_versions` map in the
protected floor. Rebuild from the trusted complete set to upgrade a legacy
floor. A parent reissue at the same head invalidates children pinned to its old
version. Keep reasons private. They may include replacement text or summarized causes.
A native head alone cannot distinguish a complete older set reissued at the same head.
The SDK calls stateless `verify --dependencies` and does not advance the floor.
A single receipt check cannot establish the current envelope set.

The exported `checkExit` accepts a check or chain. It returns 0 for reusable
`VALID` results, 1 for `INVALIDATED` or `MUST_REREAD`, and 3 for
`UNVERIFIABLE` or inconsistent status flags. Keep the floor separate from
backups. Recheck the exact approved envelope immediately before use.

An empty list also maps to 0. Before every action authenticate the current
version, target and entire expected ancestor closure. Require an explicit
`VALID`, reusable row for that exact target. Stop on missing or incomplete
responses and exceptions. Authorization remains a separate host decision.
