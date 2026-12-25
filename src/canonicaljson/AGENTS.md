# src/canonicaljson/ — Canonical JSON Module

Implements the Matrix canonical JSON encoding used for signing and hashing.
Spec authority: ../../docs/matrix-v1.19-spec/appendices.md#canonical-json

## Key files

| File | Responsibility |
|---|---|
| `Parser.cpp` | Parse JSON bytes into `Value` tree; validates structure and rejects non-canonical input |
| `ParseMemory.cpp` | What a tree takes of the process while it lives: its share of `core::ParseMemoryGate`, and giving a large tree's memory back (glibc) |
| `ParseResult.cpp` | The tree, its `ParseMemory` and the error; assignment frees in the right order |
| `Serializer.cpp` | Serialize `Value` tree to canonical JSON bytes (sorted keys, no insignificant whitespace) |
| `SerializedArrayWriter.cpp` | One JSON array for a response as text, element by element, with one element's tree alive at a time |
| `SerializedJson.cpp` | Finished JSON text inside a response tree, proved valid by each of the only ways to make one |
| `Signable.cpp` | Wraps a JSON object for signing — removes `signatures` and `unsigned` before hashing |
| `Value.cpp` | `Value` variant type: null, bool, integer, float, string, array, object, raw number, serialised JSON |
| `yyjson_adapter.c` | Thin C adapter over yyjson for raw parse speed |

## Canonical JSON rules (from spec)

- Keys in objects are sorted lexicographically by Unicode codepoint
- No insignificant whitespace
- Integers in the range `[-(2^53)+1, (2^53)-1]` only — no floats in signed/hashed data
- Strings are UTF-8 with only mandatory escape sequences (`\"`, `\\`, control chars)

## Critical constraints

- **Never sign or hash a string that was not produced by `Serializer.hpp`.** Any other
  JSON library can produce non-canonical output that silently changes the hash.
- **Do not call the serializer on event objects before stripping `signatures` and `unsigned`.**
  Use `Signable.hpp` which handles this correctly.
- `serialize_response` is for response bodies only. It alone writes a `SerializedJson`, whose text is valid JSON but not
  canonical. Never hash, sign or store its output as canonical, never let another serialiser accept `SerializedJson`, and
  never add a way to make one from unchecked text (ADR-0909).
- A response that carries many stored events adds each to a `SerializedArrayWriter` and frees its tree before the next.
  An `Array` of trees costs 23 to 64 times their text.
- The parser refuses a document past `max_values_for(size)` values, before it allocates for it (ADR-0908). Do not add a
  parse path that skips the limit or lets a caller raise it, and do not lower it: a valid 64 KiB event holds up to
  32,000 values.
- Never call `malloc_trim` where `runtime.mutex` may be held. `ParseMemory` defers it to the unlock (ADR-0944); a new
  mutex of that kind calls `defer_memory_return` and `resume_memory_return` as `RuntimeMutex` does.
- A document that takes much memory needs leave of `core::ParseMemoryGate` and fails with `memory_unavailable` while
  others hold it (ADR-0910). That is a temporary error of this server: answer 503 or 429, never 400 or 403, and charge
  nobody for it. Code that sees only the outcome of many parses compares `ParseMemoryGate::refusals_on_this_thread()`
  before and after. A new allocation in the parser or in `Value` needs a new look at `parse_cost_bytes`.
- Assigning to a `ParseResult` frees the old tree before its permit is given back; keep that order in `operator=`.
- Whoever moves `ParseResult::value` out of a document that can be large keeps `ParseResult::memory` alive for as long.
- The parser intentionally rejects duplicate keys — Matrix spec forbids them.

## Key spec sections

- [Canonical JSON](../../docs/matrix-v1.19-spec/appendices.md#canonical-json)
- [Signing JSON](../../docs/matrix-v1.19-spec/appendices.md#signing-json)
