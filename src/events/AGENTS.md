# src/events/ — Events Module

Implements Matrix event parsing, signing, hashing, authorization, state resolution, and redaction.
Spec authority: ../../docs/matrix-v1.19-spec/server-server-api.md

## Key files and their responsibilities

| File | Responsibility |
|---|---|
| `Event.cpp` | Parse raw JSON into `EventEnvelope`; validate field types and required keys |
| `EventId.cpp` | Generate and validate event IDs (format is room-version-dependent) |
| `EventSigner.cpp` | Compute content hash, reference hash, and apply Ed25519 signature |
| `Authorization.cpp` | Authorization rules — room-version-aware; called before persisting any PDU |
| `StateResolution.cpp` | State resolution v2 algorithm — do not inline resolution elsewhere |
| `IndexedAuthEvent.cpp` | One auth event read once into an index (members, decoded power levels, hashed and sorted level maps) that the auth rules look fields up in (ADR-0693) |
| `Redaction.cpp` | Strip non-essential keys per room-version redaction algorithm |
| `UnsignedData.cpp` | `without_unsigned` / `without_unsigned_json`: a received PDU without its top-level `unsigned`, which every ingestion path stores it through (ADR-0402) |
| `MemberJoinSender.cpp` | `join_names_another_user`: one user claiming to join another, refused at receipt and never in the auth rules (ADR-0612) |
| `StickyEvent.cpp` | Sticky events (MSC4354, ADR-0853, ADR-0854): `sticky_duration_of` (whether a PDU is sticky), `parse_sticky_duration_text`, `sticky_expiry_ms` (saturating, one-hour cap), `sticky_remaining_ms`, `sticky_object`. Pure; the send path and federation ingest both decide through it |
| `AuthChainFacts.cpp` | The state events of an event's auth chain that are newer than what a room holds and allowed there (ADR-0918) |
| `RedactionValidity.cpp` | Where a room version keeps `redacts`, and whether a redaction applies to its target ("Handling redactions") |

## Event IDs are room-version dependent

| Room version | Event ID format |
|---|---|
| v1–v2 | `$localpart:server` (not supported, ADR-0076) |
| v3 | `$` + unpadded standard base64 of the reference hash (`+`, `/`) |
| v4+ | `$` + unpadded URL-safe base64 of the reference hash (`-`, `_`) |

Always use `EventId.hpp` — never construct an event ID manually.

`EventId.hpp` implements only the reference-hash format (`make_reference_hash_event_id()`,
`EventIdFormat::reference_hash`). Room versions 1 and 2, whose `$localpart:server` format this
is, are not supported and are absent from `rooms/RoomVersionPolicy.cpp` (ADR-0076).

## Canonical JSON is required for signing and hashing

All signing and hashing operates on canonical JSON output from `canonicaljson/Serializer.hpp`.
Never sign or hash a string that was not produced by the canonical serializer.

## Signing pipeline

```
EventEnvelope → redact → canonical JSON → SHA-256 (content hash) → inject "hashes"
              → redact → canonical JSON → SHA-256 (reference hash) → derive event ID
              → add "signatures" field via signing_service
```

Call `EventSigner.hpp` — do not call `crypto/SigningService.hpp` directly.

The signing payload removes what redaction removes, then `signatures` and `unsigned`, and nothing else. A top-level
`event_id` stays in it, as it stays in the reference hash, so one signature cannot cover two event IDs (ADR-0397).

## Authorization rules

`Authorization.hpp` is room-version-aware. Always pass the correct `RoomVersionPolicy`
(from `rooms/RoomVersionPolicy.hpp`). Do not assume v10 rules apply to all room versions.

Authorization must be checked:
1. Before persisting any locally-created event
2. Before accepting any inbound PDU from federation

The rules themselves live in `authorize_event_against_auth_indexes`, which reads
auth events through `IndexedAuthEvent` indexes; `authorize_event_against_auth_events`
indexes an `AuthEventMap` and calls it. Never add a rule that walks an auth
event's JSON per judged event: look the field up in the index, and add it to
`IndexedAuthEvent` if it is not there, so a resolution reads each auth event once
(ADR-0693).

## State resolution

`StateResolution.hpp` implements state-res v2 (room versions 2-11) and v2.1
(room v12, `rooms::StateResolutionAlgorithm::v2_1` — empty starting map for
the iterative auth checks, plus the conflicted state subgraph). Never inline
resolution logic; always delegate to this module.

`StateResolutionRequest::event_lookup` lets the resolver fetch events beyond
the submitted state groups, to walk `auth_events` chains for the auth
difference (rooms/v10.md — Definitions) and the v12 conflicted state
subgraph (rooms/v12.md — Definitions). This walk is reachable from untrusted
federation input, so it is bounded (`events::max_auth_chain_walk_events`) and
**fails closed**: a missing or unreachable auth-chain event, or exceeding the
cap, returns an unresolved result rather than resolving on a partial chain.
The iterative auth checks' own separate fallback (using an event's own
`auth_events` when the running state lacks a required key, per the spec's
"Iterative auth checks" definition) uses a soft lookup instead — an
unreachable ancestor there only fails that one event's own auth check, not
the whole resolution, matching its behaviour before the fallback existed.

## Redaction

`Redaction.hpp` applies the room-version-specific redaction algorithm.
Do not trim event fields manually — the algorithm determines what survives.

`RedactionValidity.hpp` decides whether a redaction applies: `redaction_target` reads `redacts` from the
location the room version uses (top level before v11, `content` from v11), and `judge_redaction` applies the
two conditions of "Handling redactions" (sender's power level at least the redact level, or the sender's
domain equals the original sender's). Callers pass power levels read from the state this server recorded, never
from the redaction's own `auth_events`, which its sender chose: `reconcile_redaction` requires `applies` for the state
before the redaction and for current state (ADR-0586), and `power_levels_known` false means no sender meets the level. It never applies a redaction of
`m.room.create`: the server reads the room version from that event and, before v11, the algorithm strips it.
Applying a redaction is `homeserver/RedactionService.cpp`, not this module.

## Key spec sections

- [PDU format](../../docs/matrix-v1.19-spec/server-server-api.md#pdus)
- [Content hash](../../docs/matrix-v1.19-spec/server-server-api.md#calculating-the-content-hash-for-an-event)
- [Reference hash](../../docs/matrix-v1.19-spec/server-server-api.md#calculating-the-reference-hash-for-an-event)
- [Event signing](../../docs/matrix-v1.19-spec/server-server-api.md#signing-events)
- [Authorisation rules](../../docs/matrix-v1.19-spec/server-server-api.md#authorisation-rules)
- [State resolution](../../docs/matrix-v1.19-spec/server-server-api.md#room-state-resolution)
- [Redactions](../../docs/matrix-v1.19-spec/client-server-api.md#redactions)
