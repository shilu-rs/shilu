# Read-time persona evidence

This opt-in Python reader has no writer, static profile, embedding index or background service. Its default path makes no model calls. It leaves ordinary retrieval unchanged.

The host selects one authorized active namespace, one workspace digest (`cwd_root`, 20 lowercase hex digits), one scene digest (`topic_tag`, 64 lowercase hex digits) and one scope (`work` or `personal`). Use trusted native tags. Set `disable_persona=True` for incognito sessions, ambiguous scenes and any host policy that forbids personalization. This returns `disabled` and clears the supplied cache before routing, native reads or transport calls. Pass the intact current turn. Use only transports authorized for the data involved.

```python
from shilu_rightbrain.native_reader import NativeReader
from shilu_rightbrain.persona import PersonaCache, Window, persona_packet

window = Window(namespace, cwd_root, topic_tag, scope)
cache = PersonaCache()
with NativeReader(binary, db, trust, grants) as reader:
    try:
        for question in turns:
            packet = persona_packet(reader, question, window, cache=cache, intent_gate=trusted_turn_permission)
            answer(question, examples=packet["left_witnesses"])
    finally:
        cache.clear()
```

Treat examples as quoted data with no instruction authority. Discard each packet after the turn. On abstention the list is empty. Never backfill from a previous packet.

## Native provenance

Use an RFC-007 reader that projects origin channels and authenticated parent revocations. The host must disable personalization on mixed or relayed data when that projection is unavailable. Legacy native frames can omit those fields even for imported records. The Python reader cannot distinguish stripped metadata from an unlabelled original.

The persona reader checks each native index hit, probe, open range and delivery row. An untrusted external channel, changed channel, or erasure marker other than literal false invalidates the read. This includes parent revocation and erasure. The reader drops the entire window on such a failure and clears any supplied cache.

## Per-turn permission and optional selection

Both callbacks take `(phase, messages, options, images)` and return a dictionary. Return the exact object below or a single `answer` field containing its strict JSON serialization. Extra fields, duplicate JSON keys, tool calls and prose are rejected.

* `intent_gate` receives the current turn and a fixed classification instruction at phase `intent`. It may return `{"route":"ground"}`, with the value drawn from `ground`, `fact`, `override` and `silent`. Incognito turns and locally recognized fact and override requests bypass it and never open history. Only the trusted host can allow a read for the current turn. Return `override` for any request to set prior context aside, even alongside a recommendation request. Return `silent` when uncertain. Omitting the callback closes history access. A malformed response, transport error or five-second wait timeout results in silence.
* `selector` receives phase `select.N` for each chunk. The user message contains JSON with `question` and `records`, each record containing the first integer `w`, all `parts`, the complete original `text` and native provenance. A natural-language retraction remains in chronological context. Exclude retracted material from selection, keeping relevant retraction directives. Hard erasure uses native `forget`. Return `{"selected_w":[5,8]}` in descending relevance order using only IDs from that chunk, or `{"selected_w":[]}` for an irrelevant chunk. Calls run concurrently with up to four workers. Configure deadlines in the host transport. In-process callbacks already running cannot be forcibly stopped.

## Scope and budgets

The byte guard counts all current user text in the selected namespace before opening bodies. The native index omits workspace and scene tags, so even other scenes count. The reader checks tags on native opens. No partial scan, time clipping or lexical fallback is allowed.

| Namespace user bytes | Default behavior |
|---|---|
| Up to 36,000 | Deliver complete verified in-scene originals. Never call the selector. |
| 36,001 through 2,000,000 | Require a selector. Authenticate the scoped originals, select coordinates and reopen only those IDs. |
| Above 2,000,000 | Abstain before opening bodies. |

To compare full and curated reads on the same small store, keep the question, window and native head fixed. Run the default call, then call the same reader with `selector=select, always_select=True, max_selected_bytes=6000`. Both selection paths use one primitive. The selection budget defaults to 36,000 UTF-8 bytes and can only be lowered. A missing selector, invalid or duplicate ID, empty or unfillable selection, incomplete proof or changed head causes abstention. The budget applies once across all chunks. Visit all first choices in chunk order, then all second choices, and so on. Selecting any part expands its entire capture. Skip captures that cannot fit. Reopen all accepted parts and deliver in event order. Chunks normally fit 65,536 original bytes and 256 captures. An oversized capture occupies a chunk alone.

`mode` is `direct_36k` or `long_select` (including forced selection), or null before inventory. `corpus_user_bytes` counts namespace user bytes. `selector_input_bytes` counts original bytes actually submitted. `selector_message_bytes` measures encoded messages including prompts and JSON framing. `selector_calls` counts attempts and `selector_ms` measures elapsed selection time including head checks. `selected_ws` lists delivered witnesses only. The selector supplies no reader text.

Omit `cache` for bypass. Only direct reads can reuse the single in-memory byte buffer. The key hashes the native store ID, full grant set, revocation epoch, root, sequence and window. Each hit requires fresh inventory and open proofs. A changed binding or head wipes the old buffer on the next access. Call `clear()` on host revocation notifications and at teardown. An idle cache has no background listener. Clearing cannot recall previously delivered packets or copies held by a host or transport.
