# Canonical JSON

This capability note describes the Matrix signing-critical canonical JSON
foundation.

## Current scope

Implemented now:

- project-owned canonical JSON value model
- `yyjson`-backed strict JSON parser behind the project-owned canonical JSON
  boundary
- bounded conversion into the project-owned value model
- deterministic canonical serialization
- whitespace-free arrays and objects
- lexicographic object key ordering
- duplicate object-key rejection during parsing and serialization
- UTF-8 validation for parsed strings
- Unicode escape decoding, including surrogate pairs
- JS-safe-integer range enforcement (`[-(2^53)+1, (2^53)-1]`) for integer
  values in both parsers; the general parser checks unsigned values before
  converting them to signed storage
- rejection of floating-point/exponent numbers in the strict signing parser
- a second general-purpose parser (`parse_json()`, alongside the strict
  `parse_lossless()`) that preserves doubles and exponent notation; this is
  the project's general-purpose non-signing JSON parser, used throughout the
  codebase (appservice registration/client payloads, federation IPC frames,
  the worker pool, federation request routing, push gateway payloads, sliding
  sync, trust & safety) and not limited to account data and `m.tag`
- DoS bounds enforced during parsing: maximum nesting depth of 64
  (`max_depth`, `src/canonicaljson/Parser.cpp`) and a maximum of 65536 members
  per object (`max_object_members`, `include/merovingian/canonicaljson/Parser.hpp`),
  with `O(n)` duplicate-key detection (`std::unordered_set`, not a quadratic
  scan) on both parse (`Parser.cpp`) and serialize (`Serializer.cpp`)
- A document may hold at most `max_values_for(size)` values, 2^23 or one for each 8 bytes, counted before anything is
  allocated (`too_many_values`, ADR-0908). A document that takes more than 16 MiB of memory needs its share of
  `core::ParseMemoryGate` and fails with `memory_unavailable`, a temporary error, while others hold it (ADR-0910).
- `serialize_response()` serialises response bodies and is the only serialiser that writes a `SerializedJson`
  (finished JSON text, ADR-0909); `serialize_canonical()` and `serialize_canonical_strict()` refuse it.
- stable parser and serializer error names
- signable object view scaffolding
- Matrix spec conformance fixture suites in `tests/conformance/`: room-version
  table, event graph, PDU format, redaction, and state resolution
- parser and serializer unit tests
- parser/serializer fuzz target

## Rules

Canonical JSON is security-critical because Matrix event IDs and signatures
depend on deterministic serialization. The event engine now uses canonical JSON
for Matrix content hashes, reference-hash event IDs, and redacted Ed25519
signing payloads.

The parser and serializer must:

- never emit insignificant whitespace
- sort object keys lexicographically
- reject duplicate object keys
- reject invalid UTF-8
- reject lossy numeric forms
- preserve integer values without lossy conversion
- avoid dependency-defined signing semantics

`yyjson` is used only to parse strict RFC 8259 JSON and validate UTF-8. A small
C adapter owns the direct `yyjson.h` include so C++ static analysis and warning
policy stay focused on project code. The parser copies parsed data into
`merovingian::canonicaljson::Value` and applies Matrix-specific policy there.
No `yyjson_*` type is exposed outside the canonical JSON implementation.
Unicode escape decoding, including surrogate-pair handling, is not
reimplemented in project code — it is delegated entirely to vendored `yyjson`;
`convert_yyjson_value()` (`src/canonicaljson/Parser.cpp`) copies already-decoded
string bytes out of the `yyjson` document.

## Numeric policy

The strict signing parser (`parse_lossless()`) only accepts integers within
the JS-safe-integer range `[-(2^53)+1, (2^53)-1]`. Floating-point values,
exponent notation, and integers outside that range are rejected even though
`yyjson` can parse broader JSON number forms. This keeps Matrix signing
inputs lossless and deterministic. `is_canonical_int64_token()`
(`src/canonicaljson/Parser.cpp`, around line 102) explicitly rejects negative
zero (`-0`, per the spec's "Numbers that are negative zero MUST NOT appear in
canonical JSON") and any leading-zero integer token (e.g. `01`) other than the
literal `0` itself; an explicit leading `+` sign is never seen by this
function at all, because the underlying `yyjson` read is strict RFC 8259
(`YYJSON_READ_NOFLAG`/`YYJSON_READ_NUMBER_AS_RAW`, no permissive extensions),
which already excludes a leading `+` from being tokenized as a number. The
separate general-purpose parser (`parse_json()`) accepts doubles and exponent
notation for payloads that are never signed. Values parsed as integers outside the
canonical range return `integer_out_of_range`, including `UINT64_MAX`; they
never wrap to negative values (HTTP-7).

The serializer mirrors this split: `serialize_canonical_strict()` rejects a
`Value` tree containing any double with `CanonicalJsonError::float_not_allowed`
instead of serializing it, and is the entry point `EventSigner.cpp`,
`EventId.cpp`, and `Signable.cpp` use for signing/hashing payloads.
`serialize_canonical()` still accepts floats — via a portable escalating-precision
`snprintf`/`strtod` round-trip search, not the fixed-precision `std::to_string`
formatting an earlier version used (`std::to_chars`'s floating-point overload
was considered but isn't implemented on every supported toolchain, e.g.
NetBSD's libstdc++ build only has the integer overloads) — because it is also
the general-purpose serializer for ordinary, never-signed JSON responses that
legitimately contain floats (e.g. `m.tag` `order`, account data). Because
`snprintf`/`strtod` both consult `LC_NUMERIC`, the formatter normalizes the
active locale's decimal separator back to `.` so float output stays valid
JSON even if some library calls `setlocale()` (#435).

`parse_preserving_numbers()` is `parse_lossless()` except that a number refused
for being a float or out of range is kept as a `RawNumber` holding the bytes it
arrived with. Every other rule of the parser still holds. `serialize_canonical()`
writes a `RawNumber` back verbatim and `serialize_canonical_strict()` refuses it,
so it can never reach a hash or a signature this server makes. Its only use is
rebuilding what a peer signed for X-Matrix authentication, and reading a `/send`
body so that one PDU's number costs that PDU alone (ADR-0398).

## Signable object view

`make_signable_object_view` elides the top-level `signatures` and `unsigned`
keys (per the spec's Signing JSON procedure) and serializes the result with
`serialize_canonical_strict` — it is a signing-scoped entry point, so a
`Value` tree containing a float fails closed rather than being serialized.
Signing-key identifiers are not part of the signable view: `events::event_signer` (`src/events/EventSigner.cpp`) files each signature under the server name and key ID in `signatures`.
