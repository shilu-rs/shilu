# Shilu for Node.js

Install a released package with `npm install shilu`. Use ESM and Node 22.18+
or newer. The SDK invokes the native executable directly without
third-party runtime libraries.

```ts
import { Memory } from "shilu";
const m = new Memory("./memory");
const r = m.ingest("Project Orchid launches Friday.", { namespace: "file", source: "plan-a" });
const a = await m.read("When does Orchid launch?");
if (!m.verify(a)) throw new Error("Unverified evidence");
```

The constructor initializes `canonical.db` and `trust/` together. Set
`{ allow: ["file", "clip"] }` to customize those default namespace grants.
It looks for `options.binary`, then an optional
`@shilu-rs/<platform>-<arch>` package exporting `bin/shilu` or `shilu`
(add `.exe` on Windows), then `SHILU_BINARY` and finally PATH. From source,
run `npm run build` with the development dependencies installed before
importing the package. Native calls are synchronous and block the event loop.

## Originals and readers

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
decision, call `remember({ subject, scope, key, text })`. To supersede it,
use the same slot and `{ witness: next.witness, op: "SUPERSEDE", target: old.action }`.
Native `remember --json` uses process arguments. For sensitive content use
`ingest` over stdin and pass only the witness ID to `remember`.

## Erasure

```ts
const plan = m.forgetPreview(r.logical);
// Review target_count and approve this exact plan before continuing.
const receipt = m.forgetConfirm(r.logical, plan.plan);
if (receipt.bytes_decryptable !== 0 || m.verify(a)) throw new Error("Check erasure");
```

Confirmation is irreversible. The SDK compares scoped index pages before
and after revocation, checks the native unit and quote count changes and
reopens each removed witness to check for zero decrypted bytes. Cost scales
with visible index size. Use a quiet store. Concurrent writes, incomplete
scans or unavailable witnesses can prevent proof. An error saying erasure
committed means the write succeeded and proof is incomplete. Copies already
exported to readers or in-memory answers remain with their recipients.

## Integrations

`m.mcpConfig()` returns the native read-only stdio server's `command` and
`args`. Import `openaiTools`, `anthropicTools` or `vercelTools` from
`shilu/adapters` for JSON definitions of locate, open and resolve. Bind
execution to your scoped instance. With Vercel AI SDK, wrap each raw
`inputSchema` in the framework's `jsonSchema()` helper.
