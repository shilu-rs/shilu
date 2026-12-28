# Scoped reading (`read_full` & `unified_read`)

Use `shilu_rightbrain.unified_read.unified_read` for scoped snapshot reads and
`shilu_rightbrain.read_first.read_full` for low-level exchanges. The host controls
grants, seed, snapshot and model transport. Configured readers and sieves may receive original text.

- Default text thresholds are 450,000 and 1,050,000 bytes. Whole reads depend on scope and framing. Oversized non-PDF fast reads fall back to `read_full`.
- Deep reads can use scans or outlines and neighborhoods. The sieve receives scoped text and returns IDs. A second pass runs only when needed. Seeds can be omitted to fit 36,000 bytes of text or 32,000 for decisions. A recent-turn search cannot guarantee recall.
- Visual text is capped at `max(36,000, whole_max_bytes)`. Images are accounted separately. Check coverage and retained evidence before answering.

```python
result = read_full(
    host, reader=(system, question), seed=verified_packet, call=transport,
    namespaces=allowed, known_at=sequence, now=aware_datetime,
    binding=current_grants,
)
```

The synchronous transport receives phase, messages, model options and the tuple of PNGs encoded in that request. Send the messages as supplied. Do not append the PNGs again. Return an answer string in the answer field or a single native function call in tool_call, optionally with the exact request digest in request. The SDK checks the dialogue and never parses an answer as an action. A short preamble accompanying a valid action is discarded. Never log that text.

Seed text consists of framed originals, titled attachments or page captions. The seed includes text, images, ids, direct, snapshot and any pages, docs and included_docs. The host must bind the PDF and renderer to the same scope. An independent grant change aborts the call. Inspect binding for the answer digest, first-pass proofs, subsequent tool views, actual terminal images, image history and coverage warnings. Always surface conflict and unknown_after_erasure. A successful answer is not a guarantee of complete coverage.

Search returns whole authorized originals within a 16 KiB per-step allowance. Long originals return a centered section and an eligible handle for a focused open. Use open for titled attachments and specific sections, neighbors for verified adjacent turns, and page for unseen pages. These actions use the existing scoped read interface. The first two requests may answer directly. Following a second action, the final request retains text and native tool exchanges with tool choice none and no tools. Previously sent images are never resent. Actual provider cache hits and continued visual availability depend on the transport.

For scripted investigations, pass a local transport to `read_full`. Never reuse a result after permission, epoch, scope or original verification fails.

Supply `snapshot` as a three-element sequence containing the cursor string, nonnegative integer revocation epoch and nonnegative integer searchable sequence, in that order. The reader rejects an absent or inconsistent snapshot before model disclosure.

When a native open identifies a split text capture, the reader verifies all siblings before dispatch. It excludes the entire capture if private tags are present or if more than 16 witnesses would be required. Inspect `trace.excluded` for exclusions. Keep individual records small. The canonical store still contains the original bytes and authorized low-level opens can return them. Redact before import if the original must never be stored.
