# Event engine

State resolution fetches required mainline power-level ancestors through the
shared auth-event source, including external lookup. Missing, cyclic or
truncated ancestry fails closed. Room-v12 conflicted subgraphs memoize distinct
vertices, validate the reachable DAG, and compute the union of paths by reverse
reachability; shared paths do not repeatedly consume the event budget. See
[ADR-0095](adr/0095-bound-state-resolution-by-distinct-auth-events.md).

This capability note describes the Matrix event-engine foundation on top of
canonical JSON.

## Current scope

Implemented now:

- Matrix reference-hash event IDs using SHA-256 and unpadded Base64: the
  standard alphabet in room v3, URL-safe from v4
- Matrix content-hash calculation that removes `unsigned`, `signatures`, and
  `hashes` before canonical JSON hashing
- federated join and leave templates replace any existing `hashes` object
  with the freshly calculated `sha256` content hash before signing, so a
  resident server's template cannot cause duplicate JSON members in the
  outgoing event (Matrix v1.19
  [adding hashes and signatures](matrix-v1.19-spec/server-server-api.md#adding-hashes-and-signatures-to-outgoing-events))
- event envelope parsing and validation for core Matrix fields
- event signing payload construction that redacts by room version and excludes
  `unsigned` and `signatures`
- Ed25519 signature attachment, Matrix unpadded Base64 encoding, presence
  checking, and provider-backed verification against the signed payload
- runtime-created room events now receive Matrix content hashes,
  reference-hash event IDs, and Ed25519 signatures before persistence
- room-version policy registry for the supported stable room versions (v3-v12)
  used by version-aware auth, redaction, and state-resolution lookups. Versions
  1 and 2 are not supported and are refused on every path (ADR-0076): their
  event ID travels in the event rather than being a reference hash, and was
  never implemented
- room-version policy shape for event format, redaction rules, auth rules, state resolution, and event ID format
- redaction with room-version-dependent top-level and event-content key retention.
  Beyond the `RedactionRules` buckets (v1–v7, v8–v10, v11+), two
  `RoomVersionPolicy` flags carry finer rules: `redaction_keeps_aliases`
  (m.room.aliases keeps `aliases` in v1–v5 only; rooms/v6.md removed it) and
  `redaction_keeps_join_authorisation` (m.room.member keeps
  `join_authorised_via_users_server` from v9). No version keeps any
  m.room.third_party_invite content (0.12.13; the redacted form feeds the
  reference hash, so a divergence here changes event IDs)
- `origin_server_ts` uses wall-clock Unix-epoch milliseconds per Matrix spec
- event depth is persisted in the database and survives server restarts
- full Matrix v6+ event authorization rules (14-step algorithm per spec
  section 10): create events, sender-domain validation, member joins/invites/
  leaves/bans with join-rule and power-level checks, power-level elevation
  guard (applied to the sender's own entry too, per spec rule 9.9 — a user
  cannot self-elevate above their current level in a single event), removal
  and demotion guard over the union of old and new `users` keys (per spec
  rule 9.8 — a user at or above the sender's power cannot be changed or
  removed by a non-superior sender), state-default and events-default power
  enforcement.
- **Legacy authorization boundaries (EVT-10, EVT-11, EVT-12(a,c)).**
  In v3-v9, both state and message `events[type]` thresholds honor integer
  strings (including a single sign, leading zeroes and surrounding ASCII
  whitespace). Any present `content.third_party_invite` on an invite enters
  third-party authorization; a scalar, null or array is rejected rather than
  treated as an ordinary invite. In v3-v5 only, `m.room.aliases` is allowed
  after the create/federation checks exactly when its `state_key` equals the
  sender's complete domain, without a membership or power-level requirement.
  Named inbound auth events with persistent status `rejected` are refused.
  State resolution carries that trusted status separately from signed JSON and
  skips rejected own-auth fallback entries without truncating auth-chain walks;
  `soft_failed` and `outlier` are not rejection. This does not blanket-remove
  rejected state-resolution candidates, which the spec can reauthorize.
- **Legacy floating power levels (EVT-12(d)), auth rules only.** v3-v5 permit finite
  floating power levels with truncation. `RoomVersionPolicy::power_levels_accept_floats`
  is set for those versions and `src/events/Authorization.cpp` truncates
  accordingly, but only for values that are already parsed. Hashing and parsing stay
  strict, so a received event that contains a float still fails parsing before
  authorization and cannot be accepted over federation ([ADR-0150](adr/0150-legacy-float-power-levels-are-read-by-the-auth-rules-but-never-hashed.md)).
- **rule 1 (`m.room.create`)**, complete since 0.12.4: no `prev_events`; the
  `room_id`/`sender` domain relationship for v1-v11 and the absence of
  `room_id` for v12 (MSC4291); a recognised `content.room_version`; and the
  creator fields (`content.creator` before v11, `content.additional_creators`
  validated as user IDs in v12). None of these was enforced before 0.12.4,
  which let a federating server mint a room whose ID claimed another
  homeserver's domain.
- **rule 8**, since 0.12.4: a state event whose `state_key` starts with `@`
  must have that key equal the `sender`. `m.room.member` never reaches this
  rule — it returns from its own branch, exactly as the spec's rule 5 does.
- **rule 9 in full**, since 0.12.4. Previously only 9.8 and 9.9 (the
  `content.users` map) were implemented. Now also: 9.1-9.3 (type validation of
  the scalar keys, of `events`/`notifications`, and of `users`), 9.5 (every
  alteration of `users_default`, `events_default`, `state_default`, `ban`,
  `redact`, `kick` or `invite` is bounded by the sender's power in both the old
  and the new direction) and 9.6/9.7 (the same two-sided bound per entry of
  `events` and `notifications`). The gap allowed a moderator to set
  `users_default` above their own level and take the room.
- **rule 8 (v3-v5, v12) / rule 7 (v6-v11) covers `m.room.power_levels`.** "If
  the event type's *required power level* is greater than the `sender`'s power
  level, reject" runs for power_levels events before the rule-9 bounds, with the
  `events["m.room.power_levels"]` entry as the required level and `state_default`
  as the fallback. Before this fix the power_levels branch compared only against
  `state_default`, so a level-50 moderator could rewrite a room whose
  `events["m.room.power_levels"]` was 100 (the createRoom default), and
  conformant peers rejected the event. The `events` value is read with the room
  version's rules (string-encoded before v10; float before v6, truncated, ADR-0150).
- **A negative `users` entry is the user's level.** The `users` lookup returns
  `std::optional<int64_t>` and `users_default` applies only when the user is
  absent from `users`. Before this fix a `-1` sentinel meant "absent", so a user
  explicitly muted at a negative level was given `users_default` and could send
  and kick again. Every consumer (send, kick, ban, invite, redaction targets,
  power-level target rules 9.8/9.9, the state-resolution power ordering and the
  push sender level) goes through this lookup.
- **The first `m.room.power_levels` event is the creator's to send, and that is the spec.** Rule 9.4 ("allow when
  there is no previous `m.room.power_levels` event") is reached only after rule 7 (rule 8 in v3-v5 and v12), "If the
  event type's required power level is greater than the sender's power level, reject". With no power-levels event the
  required level is the default `state_default` of 50 and the sender's level is the creator's 100 (infinite in v12) or
  the default 0 (client-server API, `m.room.power_levels`), so a joined member who is not the creator is refused by the
  spec itself. Rule 9.4 then lifts only the bounds on what the first event may set (rules 9.5 to 9.9 compare against an
  event that does not exist). The code does exactly this; an earlier note here called it a deliberate deviation, which
  it was not. Tests: `tests/conformance/test_event_auth_rules.cpp`, "let the creator send the first
  m.room.power_levels event".
- **`content.events` never resolves a scalar power key.** That map keys event
  *types* to levels, so `ban`, `kick`, `redact`, `invite`, `users_default`,
  `events_default` and `state_default` are not names it can carry. Until
  0.12.4 `extract_power_level_key` fell back to it when a top-level key was
  absent, which let a sender smuggle a scalar value in under an event-type
  name and, for example, drop the effective ban level to zero. Kick/unban and ban additionally require the sender's power to
  be strictly greater than the target's own power level (spec rules 5.4/6.2)
  — the `redact`/`ban` power levels are not consulted when authorizing
  `m.room.redaction` itself (issue #410); it is authorized through the same
  `events[type]`/`events_default` path as any other message event. `redact`
  only governs whether an already-authorized redaction is *applied* to its
  target (see docs/matrix-v1.19-spec/server-server-api.md#redactions)
- auth-event map construction from current room state for authorization
- auth checking wired into the event sending path: composed events are
  authorized against current room state before persistence; auth is
  conditional on the presence of a create event in room state to allow
  the simplified room-creation bootstrap flow
- auth checking wired into the inbound federation PDU path: `pdu_sink`
  (`ingest_pdu_event`, `LocalHttpRouter.cpp`) originally ran
  `authorize_event_against_auth_events` against the room's current resolved
  state only, before calling `store_event_with_state`; events that fail auth
  return `rejected_auth` without a non-200 HTTP status (per Matrix /send spec
  — non-200 causes the remote to back off all federation). **Superseded by
  ADR-0064 phase B2** (below): the current-state check is now the *soft-fail*
  step (step 6), run only after separate auth checks against the event's own
  `auth_events` (step 4, reject) and the state before the event (step 5,
  reject) — see "Phase B2: the receipt-order auth checks themselves" below.
- auth checking wired into the federation membership endpoints — `send_join`,
  `send_leave`, and `send_knock` run the identical
  `authorize_event_against_auth_events` gate, against the room's current
  resolved state, before the membership acceptor persists the event or the
  membership row. Until 0.12.7 these endpoints verified only the inbound PDU's
  Ed25519 signature, content hash, and sender/origin consistency, then checked
  that the room existed — but signature verification establishes **who signed
  an event; it never establishes whether they are permitted to make the
  transition.** A remote server holding any valid signing key could join a
  user into an invite-only room, or move a membership it had no power level to
  move, simply by presenting a correctly signed PDU. Both write paths into the
  store — the ordinary `/send` transaction path above and the membership
  acceptor here — must enforce this gate: a rule enforced on only one of two
  paths into the same store is not enforced at all
- an `m.room.member` join whose `sender` is not its `state_key` is refused at receipt by `events::join_names_another_user`
  (`ingest_pdu_event`, backfill, the membership acceptor, a resident's `send_join` answer). The auth rules still allow one
  for a room's creator, as the spec writes them: state resolution re-runs them (0.12.92, ADR-0612).
- a resident's answer to this server's `send_join` passes the receipt checks before anything is stored (0.12.70, F-45,
  ADR-0369): a content hash mismatch is redacted, and `authorize_send_join_answer` judges `state` and `auth_chain` in
  dependency order from the answer's own events, dropping what fails and refusing a join the rest does not authorise;
- a PDU parked during a join is verified afresh and rebuilt under the version the stored create declares, and ingestion
  refuses an envelope naming any other version (0.12.70, F-44, ADR-0370);
- an event fetched to fill a gap is also checked against the current state and stored `soft_failed` on failure, with its
  state group (0.12.70, F-16, ADR-0371);
- membership endpoint/content agreement (0.12.16, FED-6): `send_join`,
  `send_leave`, and `send_knock` validate the membership value, event type,
  authenticated-origin/sender relationship, sender/state-key equality, and
  URL room/event identifiers before invoking the acceptor. The main-process
  mutation sink repeats these structural checks before changing state and
  derives the stored membership from the validated event, never the route
- receipt EDU ACL enforcement (0.12.16, FED-8): the main-process mutation
  sink checks the authenticated sending origin against each receipt room's
  current server ACL. Denied rooms are skipped individually so a mixed EDU
  still updates allowed rooms; this also guards direct worker-relay calls
- creator identity is room-version-aware: room versions v1-v10 use
  `m.room.create.content.creator`, while v11+ use the create event's `sender`
  and ignore a legacy `content.creator` field. Creator identity alone does not
  grant room membership or permit ordinary event sends.
- creator bootstrap joins are accepted only when `prev_events` contains exactly
  the authoritative create event ID. Versions before v12 use the ID from
  persisted room state; v12 derives the create event ID from the room ID.
  Additional v12 creators receive the specified power privilege but not
  implicit bootstrap membership. Locally-created v11+ create events remove a
  client-supplied legacy `creator` property.
- v2 state resolution algorithm: conflicted/unconflicted partition, power
  events (spec definition) sorted by reverse topological power ordering and
  auth-checked first, remaining events ordered by the mainline of the
  partially resolved power levels (transitive power-levels walk with the
  spec's ∞ sentinel for events with no mainline ancestor), iterative
  auth-based conflict resolution
- helper functions for power-level extraction, membership parsing, sender
  domain extraction
- restricted-room join auth accepts a valid
  `content.join_authorised_via_users_server` when the named resident user is
  joined and has sufficient invite power. The auth rules see only that the
  authorising server's signature is present (they have no key resolver); every
  path that admits a remote PDU verifies it cryptographically with
  `federation::verify_join_authorising_server_signature` first: `/send`,
  `send_join`, worker relay, backfill ingestion, and the `send_join` state this
  server stores when it joins a remote room (0.12.31, ADR-0171). The rule is
  new in room version 8 (rooms/v8.md rule 4.2); in versions 3 to 7 the property
  is ordinary content and the helper accepts without checking (ADR-0356).
  The membership and power checks need the authorising user's
  `m.room.member` event in the auth map, which "Auth events selection"
  names for such a join. State resolution has always selected it; since
  0.12.32 the router's ingestion maps (`build_auth_event_map_from_entries`)
  select it too, so restricted joins received over federation are accepted
  when they should be
- the sender's signature is checked against every key ID listed for its
  server, not only the first (0.12.36, R05, ADR-0183):
  `federation::authorize_federation_pdu_sender` on `/send`, `send_*`,
  `/invite`, worker relay and backfill, and
  `federation::verify_server_signatures_on_event` for the `send_join` state
  this server stores. Candidates are the `ed25519:` key IDs in the event's
  order, without repeats, each through the caller's admitted lookup; more than
  four is refused before any lookup. A key that does not resolve, or expired
  before the event's `origin_server_ts`, is skipped; every other signature must
  verify, and at least one must ("If all signatures from known unexpired keys
  ... are found to be valid"). The authorising-server check (ADR-0171) still
  accepts any one valid signature, as its auth rule says
- as the resident of a restricted room (0.12.36, R04, ADR-0184, ADR-0185),
  `homeserver::decide_restricted_join` checks the allow conditions against this
  server's current state (at most 32 conditions; a room it holds no state for,
  or is no longer joined to, cannot be validated). `make_join` names the lowest local user ID with invite
  power in `join_authorised_via_users_server` and that user's member event in
  `auth_events`, or answers 400 `M_UNABLE_TO_AUTHORISE_JOIN`, 400
  `M_UNABLE_TO_GRANT_JOIN` or 403 `M_FORBIDDEN`; federation workers relay
  `make_join` to main. The `send_join` acceptor co-signs a join naming a local
  user only when the decision authorises that user, before any auth check or
  storage, after dropping any signature filed under this server's name, and
  refuses it unsigned otherwise. A local user's join into a local
  restricted room carries the field, and `compose_signed_event` refuses any
  local join naming a local authoriser the decision does not accept (so
  `PUT /state/m.room.member` cannot skip the check). When the decision is
  `unable_to_grant` for a local user's `/join` (0.12.64, ADR-0287, ADR-0288), the
  join waits for the room's in-flight events, decides again, and then goes
  through another resident: make_join and send_join to the servers the client
  named, then other servers with joined members (at most 4), and the resident's
  co-signature (same reference-hash ID as the join this server signed, both
  signatures verified) is merged into this server's own join, which is stored as a received event (ADR-0302); the answer's state is not
  used. If every candidate fails, the client gets the 403
- a content-hash mismatch on a direct membership endpoint redacts, it does not
  reject (0.12.36, R06): `handle_send_membership` and `handle_invite` refuse
  only a signature failure (400 `M_INVALID_PARAM`); the acceptor and the
  invite handler redact and then store, authorise, sign and return the
  redacted copy. The `send_join` response `event` is the copy this server
  stored, never the raw request body
- each join rule is recognised only in the room versions that define it
  (`RoomVersionPolicy::knock_join_rule` v7+, `restricted_join_rule` v8+,
  `knock_restricted_join_rule` v10+). From v10, `knock_restricted` joins
  follow the restricted rule (rules 4.3.5) and knocks accept `knock` or
  `knock_restricted`; before v7 a `knock` membership is rejected. A join rule
  the version does not define, including the non-spec `restricted_v2`, falls
  through to "Otherwise, reject" (0.12.13)
- self-leave (`membership: "leave"`, sender matches state_key) is only
  authorized when the sender's current membership is `invite`, `join`, or
  `knock` — a banned or never-joined user cannot self-leave (which would
  otherwise flip `ban` to `leave` and let a banned user re-enter via a normal
  join/knock)
- an `m.room.member` event with an unrecognized `membership` value is
  rejected outright rather than defaulting to `leave`
- third-party (3PID) invite auth: an `m.room.member` event with `membership:
  "invite"` and a `content.third_party_invite` property is authorized against
  the full spec rule tree — target-not-banned, `signed.mxid`/`token`
  presence, `signed.mxid == state_key`, a matching `m.room.third_party_invite`
  state event for `signed.token`, sender match against that event's sender,
  and Ed25519 signature verification of the canonical `signed` payload
  (`{mxid, sender, token}`) against `content.public_key`/`public_keys` on the
  `m.room.third_party_invite` event. `m.room.third_party_invite` event
  creation itself is gated on the room's invite power level (not the generic
  `state_default` power other state events use). `crypto::ed25519_verify` is
  a new stateless verification entry point (no signing-key store needed) used
  for this and by the production `Ed25519Provider`
- unit coverage for content hashes, reference-hash event IDs, event envelope
  parsing, signing payloads, signature attachment/verification, redaction,
  room-version fixtures, full auth rule steps, and v2 state resolution
- **inbound federation PDU size and field-count limits enforced before
  hashing/authorization (0.12.13, M3).** A PDU is capped at 65 536
  bytes measured on the event without its `unsigned` member, which no
  signature or hash covers ([ADR-0537](adr/0537-the-pdu-size-limit-is-judged-without-the-relays-unsigned.md)).
  A raw body above four times that limit (`max_raw_pdu_bytes`) is refused
  before parsing, as a bound on parse work only. `prev_events` at 20, and `auth_events` at 10, all checked by
  `pdu_format_violation` before any content hashing or signature work, on every
  path that takes events from another server: `parse_inbound_pdu_envelope`,
  `returned_pdu_is_well_formed` and `filter_verified_send_join_events` (ADR-0399). The same check refuses a PDU whose
  `depth` is missing, negative, not an integer or above 2^53 - 1 (`pdu_depth_violation`): the spec makes `depth`
  required, so it is never read as 0; an invite's event goes through `pdu_depth_violation` too. A resident's
  `make_join`/`make_leave`/`make_knock` template goes through `pdu_format_violation` once this server has completed it
  and before it hashes and signs it (F-13); the three calls cap the response at four times the event limit.
  `sender`, `room_id`, `state_key`, and `type` are capped at 255 bytes by
  `matrix_id_is_valid` and `parse_event_envelope`. See
  `include/merovingian/events/Limits.hpp` and
  [ADR-0067](adr/0067-enforce-federation-pdu-size-and-field-limits-before-hashing.md).
- **`content.m.federate: false` enforced for every room version (0.12.13,
  M4).** Authorization rule step 3 now rejects cross-domain senders in v1–v5
  rooms that disable federation, not only in v6+ and v12. When `m.federate`
  is absent or `true`, cross-domain senders remain permitted in all versions.
  Test: `tests/conformance/test_event_auth_rules.cpp` (`[m04]`).

Not implemented yet:

- sending an accepted `send_join` event on to the room's other servers is done
  (0.12.60); an ordinary (non-resident) federated join still stores its own
  signed copy of a restricted join, not the resident's co-signed `event`
- (done, see "Third-party invites over federation" below) the `exchange_third_party_invite` endpoint and
  `3pid/onbind`
- room versions 1 and 2: deliberately unsupported (ADR-0076). The registry in
  `RoomVersionPolicy.cpp` holds room versions 3 to 12 only, and
  `find_room_version_policy()` returns no policy for 1 and 2, so every path
  (createRoom, joins, invites, PDUs) refuses them. `EventFormat` has the single
  value `room_v3_plus` and `EventIdFormat` the single value `reference_hash`, so the
  `$localpart:server` event-ID format, the event-ID-domain signature and state
  resolution v1 those versions need do not exist in the code

## Runtime wiring

The local runtime path now serves room creation, local joins, local sends,
state summaries, joined room listing, and bounded sync summaries through the
client-server Matrix JSON adapter. Local sends compose Matrix-shaped room
version `12` events, persist the active server signing key, store signed event
JSON, record previous-event, auth-event, and signature rows, and authorize
events against the current room state before persistence. Sync deliberately
returns event counts and membership summaries rather than plaintext event
bodies, preserving the server-blind encrypted-room posture while the full
Matrix sync stream is still unfinished.

State-event materialization follows Matrix semantics: an event is a state event
when the `state_key` member is present, including when that state key is the
valid empty string.

## Signing boundary

The event signing payload follows the Matrix event signing pipeline:

1. Redact the event with the room-version policy.
2. Remove `unsigned` and `signatures`.
3. Serialize as canonical JSON.
4. Sign the canonical bytes with the active Ed25519 provider and store the
   signature as Matrix unpadded Base64 under `signatures.<server>.<key_id>`.

Nothing else is removed. A top-level `event_id` is kept by redaction, so it is signed, as it is hashed into the
reference-hash event ID: adding the field to a signed event breaks the signature instead of giving it a second ID.
From room version 3 on such a PDU is refused outright (rooms/v3.md, ADR-0397).

Step 3 uses `canonicaljson::serialize_canonical_strict()`, not the general-purpose
`serialize_canonical()` — it fails closed with `CanonicalJsonError::float_not_allowed`
on a `Value` tree containing any double, rather than serializing one. `EventId.cpp`'s
reference-hash computation and `Signable.cpp` use the same strict entry point. Floats
are already excluded from this path in practice by `parse_lossless()` rejecting them
at the parse boundary, but the strict serializer closes the same gap for any Value
tree built programmatically rather than parsed.

Verification rebuilds the same canonical payload, decodes the Matrix Base64
signature, and delegates Ed25519 verification to the configured provider.

`signing_key_id_is_valid` delegates the key id's shape to
`crypto::ed25519_key_id_is_valid`, which requires the `ed25519:` algorithm
prefix. A Key ID is the algorithm and version combined (spec, Appendices
§Cryptographic key representation); a bare version string is not one.

**The signing diagnostic never carries the payload.** `sign_event_for_server`
emits each payload's byte count and SHA-256 digest, not the canonical signing
payload or the signed event JSON. Logging those put full event bodies in debug
logs, which `src/observability/AGENTS.md` forbids, and under field names the
redactor did not recognise. The digests are still enough to compare
byte-for-byte with a federation peer when triaging a `BadSignatureError`: equal
digests mean equal payloads.

Runtime signing keys are generated from system entropy using
`crypto_sign_keypair` rather than being deterministically derived from public
server identity values.

The seed is persisted encrypted under the master key and **reused across
restarts**: a new key is minted only on first boot or through an explicit
rotation, and a key whose published `valid_until_ts` window has lapsed is
republished rather than replaced. Silent regeneration is prohibited, because a
key minted behind the running signing provider can sign nothing and no peer has
ever seen it. See [ADR-0017](adr/0017-never-regenerate-a-signing-key-silently.md)
and `docs/crypto-boundary.md`.

## Event IDs

`make_content_hash` calculates the Matrix content hash over the unredacted
event after removing `unsigned`, `signatures`, and `hashes`. `make_reference_hash`
redacts the event, removes `unsigned` and `signatures`, canonicalizes, and
calculates the SHA-256 reference hash. `make_reference_hash_event_id` prefixes
the unpadded Base64 reference hash with `$`: URL-safe from room v4, the standard
alphabet in v3 (`RoomVersionPolicy::event_id_url_safe_base64`, rooms/v3.md).
`make_reference_hash` itself always returns the URL-safe form.

The redaction algorithm is room-version specific, so every entry point takes the
event's own `RoomVersionPolicy` — including `make_content_hash_id`, which until
0.12.9 hardcoded version 12 regardless of the event. There is deliberately no
defaulted version: an ID computed under the wrong room version does not match
the one other servers derive.

`verify_pdu_content_hash` extracts the claimed `hashes.sha256` field from an
inbound PDU and compares it against the result of `make_content_hash`. A
mismatch does not reject an inbound federation PDU: the event is redacted and
processing continues with the redacted form, as Matrix Server-Server API v1.19
requires (see "Checks performed on receipt of a PDU" below).

For room version 12 (MSC4291) the room ID is the `m.room.create` event's
reference hash with a `!` sigil — the same hash as the create event ID, which
uses `$` — and carries no `:server` domain. `create_room` composes the create
event first to derive this ID. A v12 create event has no `room_id` and no
`prev_events`, so two from one user with the same content in the same millisecond
would be byte-identical and derive the same room ID; `create_room` therefore stamps
each create event strictly after the previous one it composed
(`HomeserverRuntime::last_create_event_ts_ms`) and moves past any timestamp whose
room ID already exists, as after a restart with the clock stepped back
([ADR-0156](adr/0156-stamp-v12-create-events-with-a-strictly-increasing-timestamp.md)).
A received v12 `m.room.create` PDU has no `room_id`, so
`room_id_for_received_event` (`src/federation/InboundIngestion.cpp`) takes its room ID from
its own event ID (0.12.81, F8). The create event is also excluded from every other
event's `auth_events`, because the room ID already implies it. Room versions 10
and 11 keep server-scoped IDs (`!opaque:server`), a `room_id` in the create event,
and the create event in `auth_events`.

## Runtime event graph

Runtime events store their immediate `prev_events`, current-state-derived
`auth_events`, and attached server signatures in the persistent store.
Auth-event maps are built from current room state for authorization checking.
The v2 state resolution algorithm resolves conflicting state using reverse
topological power ordering for power events and the mainline ordering (based
on the partially resolved power levels) for the remaining events. Room v12
uses state-res v2.1: the same algorithm with three modifications (below).

In room v12, reverse topological power ordering resolves the implicit
`m.room.create` event from each candidate's `room_id` through the event index
or `event_lookup`. It uses that create event to recognise both its sender
and `content.additional_creators` as having infinite power, even though the
create event is absent from explicit `auth_events`. Each candidate still
uses its own explicit power-level ancestor, not the shared resolved state.
An unavailable implicit create event, or one with the wrong type/state key,
makes the ordering fail closed. The `[evt-8]` conformance regression covers
creator ordering and unavailable create-event lookup.

### Auth difference, full conflicted set, and the v12 conflicted state subgraph

Until 0.12.13, `resolve_state_v2` only ever considered power events that
appeared literally as one of the two conflicted state groups' entries. The
spec's Algorithm step 1 is broader: *"Select the set X of all power events
that appear in the **full conflicted set**"*, where the full conflicted set is
the conflicted state set **plus the auth difference** — events reachable only
through the `auth_events` chains of the conflicted events, not present as a
literal value in either fork's state. A power-level change hidden this way
(e.g. authorising a later ban) was silently invisible to the old resolver,
letting the ban it authorised be dropped even though the promoting event was
never actually in dispute — two conformant servers could resolve the same
input differently. `StateResolutionRequest::event_lookup` gives the resolver a
way to fetch those ancestor events (the persistent store, in production; see
`homeserver::make_store_event_lookup`, `StateBookkeeping.cpp`, used by
`compute_state_before` and `recompute_current_state`), and `resolve_state_v2`
now computes ∪Ci − ∩Ci (the auth difference across the
submitted state groups' full auth chains) before selecting X.

Room v12 (state-res v2.1, `rooms::StateResolutionAlgorithm::v2_1`) makes three
further changes (rooms/v12.md — "State resolution"):

1. The iterative auth checks (Algorithm steps 2 and 4) start from an **empty**
   state map instead of the unconflicted state map.
2. A new **conflicted state subgraph** — the union of every path along
   `auth_events` edges between any pair of events in the conflicted state set,
   endpoints included — is computed.
3. The full conflicted set additionally includes that subgraph.

Modification 1 means almost nothing is present in the running state on the
first pass for a v12 room, so the iterative auth checks' own fallback matters
far more there: per the spec's "Iterative auth checks" definition, *"If a
(event_type, state_key) key that is required for checking the authorisation
rules is not present in the state, then the appropriate state event from the
event's `auth_events` is used if the auth event is not rejected."*
`build_auth_event_map_from_state` now implements this fallback for every
slot (create, power_levels, join_rules, sender/target member,
third_party_invite, authorising_user_member) — it did not before, which made
v12 support incomplete regardless of the algorithm-selection fix, since the
empty starting map meant almost every event's own auth context needed it.

**0.12.13 (ADR-0064 phase B2) fix: the create-event deadlock this fallback
cannot break for v12.** The fallback above reads a candidate event's OWN
`auth_events` when the running state lacks a key — but rooms/v12.md rule 3.2
requires every v12 event's `auth_events` to omit `m.room.create` (MSC4291:
the create event is implicit in the room ID). With modification 1's empty
starting map and no v12 event ever naming create in its own `auth_events`,
`build_auth_event_map_from_state`'s create slot could never be filled by
either path — every v12 candidate's very first iterative auth check would
fail Step 2 ("room has no create event"), and no v12 room's state could ever
be resolved at all. Fixed by seeding `resolved`'s `m.room.create` entry from
`unconflicted` at v2.1 initialization: a room's create event cannot
genuinely be in dispute (there is exactly one per room, and every submitted
state group already agrees on it — that agreement is precisely why
`partition_conflicted_state` places it in `unconflicted`, never
`conflicted`), so seeding just this one invariant entry does not reintroduce
anything modification 1's empty-start rule exists to guard against (mutable,
genuinely-contestable state like membership or power levels).

The auth-chain walk is bounded by
`security.federation.state_resolution.max_auth_chain_walk_events`
(default 131,072 visits) and **fails closed**: a missing or
unreachable event, an over-budget walk, or an exhausted lookup returns an
unresolved `StateResolutionResult` rather than resolving on a partial chain —
`compute_state_before`/`recompute_current_state` (phase B1/B2, below) treat
an unresolved result as `PduIngestionStatus::missing_prev_state`, not a
rejection. This does not apply to the iterative auth checks' own `auth_events`
fallback above, which is intentionally soft — an ancestor it cannot reach
only fails that one candidate event's own auth check (as it already did
before the fallback existed), not the whole resolution.

One resolution reads each event's `auth_events` a constant number of times,
however many state events cite it (ADR-0599): `AuthChainGraph` turns the
reachable events into integers once, the auth difference is one pass of a bit
per group over them, enlarging X is one traversal from every power event, and
a mainline walk reuses what an earlier walk found. The cap still means one
group's chain, and the mainline depth limit still counts every hop.

The iterative auth checks read each distinct auth event once (ADR-0693). An
`IndexedAuthEventCache` per resolution copies each create, power-levels,
join-rules or member event the checks need once and reads it into an
`IndexedAuthEvent`: its members, its scalar power levels decoded, its
`users`, `events` and `notifications` maps hashed and sorted, and its
`additional_creators` as a set. The auth rules run against these indexes
(`authorize_event_against_auth_indexes`; `authorize_event_against_auth_events`
indexes an `AuthEventMap` and calls it), so judging one event costs lookups,
not a walk of each auth event, and rule 9 compares two power-levels events in
the size of the new one. `StateResolutionResult::auth_events_prepared` counts
the indexed events.

As of 0.12.18, `security.federation.state_resolution` also configures group
count, entries per group, aggregate submitted entries, distinct/conflicted
keys and mainline depth. The aggregate entry limit is checked before indexing
and prevents per-group capacity from multiplying unchecked. Defaults allow
65,536 entries per group, 131,072 submitted entries in total and 65,536 keys.
The policy applies to local event creation and federation bookkeeping;
changing it requires restart. Single-parent bookkeeping bypasses fork
resolution, so its full state can exceed a deliberately lowered resolver cap.

Three properties of the ordering are easy to get subtly wrong and are worth
stating explicitly, because all three were defects (the first two until
0.12.9, the third until 0.12.13):

- **Sender power is read through the room version's rules, not an integer-only
  accessor.** Room versions 1-9 permit power levels encoded as JSON strings and
  the authorization path already parses them, so an integer-only read in the
  resolver silently demoted such a sender to `users_default` and let a
  lower-power event win. `reverse_topological_power_sort` therefore takes a
  `RoomVersionPolicy` and reads levels through `effective_sender_power`, which
  follows `events::power_level_encoding(policy)` (integers; plus strings in
  v1-v9; plus floats, truncated, in v1-v5: EVT-12 (d), ADR-0150). **The
  resolver and `Authorization.cpp` must agree on this**: if they disagree,
  events are ordered by a power level the auth rules cannot see.
- **Code outside the auth rules reads a single power-level value through
  `events::decode_power_level(value, encoding)`**, the decoder the rules use
  for every level and every entry of `events`, `notifications` and `users`.
  Push evaluation reads a room's `notifications` levels this way, so a v1-v9
  `"room": "100"` raises the `@room` threshold to 100 instead of falling back
  to 50 (PR #523 review). A value the rules would not read (a string in v10+)
  is left out, and the evaluator's default applies.
- **The auth-event map built from resolved state includes
  `authorising_user_member`.** The restricted-join branch of the auth rules
  needs the `m.room.member` event of the user named by
  `content.join_authorised_via_users_server` to validate the join. Omitting it
  made every valid restricted join in the conflicted set fail auth, which
  diverges room state across federation rather than merely rejecting one event.
- **Sender power for the ordering comes from the candidate's OWN
  `auth_events`, never from the candidate's own new content and never from a
  shared state map.** Spec (rooms/v10.md — Reverse topological power
  ordering, rule 1): power is read "looking at their respective
  auth_events". Until 0.12.13, `power_level_from_event` read an
  `m.room.power_levels` candidate's sender power from **that same event's
  own new content** — a self-elevating power_levels event (one that grants
  its own sender a level it does not actually hold) would rank itself by
  the level it claims, not the level its own `auth_events` ancestor
  actually grants it. Every other candidate's power was read from a shared
  "unconflicted" state map, which is simply the wrong source: a candidate's
  `auth_events` can name a different `m.room.power_levels` event than
  whatever happens to be unconflicted at resolution time. Both cases are
  fixed by `find_auth_ancestor_context` walking the candidate's own
  `auth_events` (via the same fail-closed `AuthChainEventSource` used for
  the auth difference) and feeding the result to
  `events::effective_sender_power` (moved out of `Authorization.cpp`'s
  anonymous namespace and exposed publicly, so the ordering and the auth
  rules read power identically, including MSC4289 creator-infinite power
  for room v12). `reverse_topological_power_sort` correspondingly takes
  `EventJsonIndex` + `EventLookupFn` instead of a `StateMap unconflicted`,
  and returns `optional<vector<StateEventReference>>` — `nullopt` when an
  `auth_events` entry needed to answer the question cannot be resolved
  (fail closed, ADR-0063), never a default value guessed from a partial
  chain. `mainline_order` was checked against the same defect class and
  found not to have it: it already reads each event's own `auth_events`
  power-levels ancestor (it never computes a power *level* at all, only a
  mainline *position*), never a shared map.

Two further defects in this area (security audit 2026-09-29, EVT-3 and EVT-4)
were fixed after 0.12.14:

- **The unconflicted/conflicted partition is decided per key from a complete
  tally.** Spec (rooms/v10.md — Definitions): a key is in the unconflicted
  state map only if it is "present in every Si with the same value V";
  otherwise all its values are conflicted. `partition_conflicted_state`
  previously decided incrementally while walking the groups, so with three or
  more groups (`A, B, A`, `A, B, B`, `A, B, C`) a later group could re-admit a
  key an earlier group had already moved to the conflicted side. The key then
  sat in both maps, and Algorithm step 5 ("replace any event with the event
  with the same key from the unconflicted state map") overwrote the resolved
  value with whichever group came last — resolution depended on `prev_events`
  order and a ban in one fork could be dropped. The function now tallies, per
  key, the number of groups holding it and the set of distinct event ids; a key
  is unconflicted only when every group holds it with exactly one event id.
  Step 5 itself was correct and is unchanged; v2.1 (room v12) uses the same
  partition and the same step 5 (only the iterative auth checks' starting map
  differs).
- **The reverse topological power ordering is Kahn's algorithm, not a plain
  sort.** Spec: "the lexicographically smallest topological ordering based on
  the DAG formed by auth events ... ordered from earliest event to latest ...
  found by sorting the events using Kahn's algorithm ... at each step
  selecting, among all the candidate vertices, the smallest vertex". A
  power-descending `stable_sort` ignored `auth_events` edges between candidates,
  so an admin's ban that cites a moderator's kick (the kick is the target's
  membership, hence an auth event of the ban) was applied first and the kick
  then overwrote it. `reverse_topological_power_sort` now builds the
  `auth_events` DAG restricted to the set being ordered (edge from an auth event
  to each event that cites it), and repeatedly emits the smallest ready event
  (sender power descending, `origin_server_ts` ascending, event id ascending).
  The comparison is a strict total order over unique event ids, so the result
  does not depend on input order. A cycle in the auth graph, or a duplicate
  event id in the input, returns `nullopt` (fail closed) instead of looping or
  dropping events. `mainline_order` is a plain sort on (mainline position,
  `origin_server_ts`, event id) by the spec's definition, and the iterative auth
  checks apply their input in the order given, so neither shared the defect.

Two additional state-resolution properties are being closed on the 0.12.16
security-audit branch (EVT-5 and EVT-9). For room versions 10–12, mainline
ordering must fetch each power-level predecessor named by the prior event's
`auth_events`, including events absent from submitted state groups. Missing,
malformed, cyclic, or depth-truncated required ancestors now reject the
resolution instead of silently shortening the mainline and falling back to
timestamp ordering. For room v12, the conflicted state subgraph is computed
from the auth graph reachable from conflicted roots: the result is the
intersection of vertices reachable from those roots and vertices that can
reach any root. The implementation processes distinct vertices and edges
iteratively, rejects cycles and malformed/missing graph events, and uses the
existing `max_auth_chain_walk_events` cap. Focused verification is pending.

Event depth is persisted alongside the event row so ordering metadata survives
a server restart.

A locally composed event's depth is the largest depth of the `prev_events` it was
built on, plus one, and stays at 2^53 - 1 once there (`depth_after_prev_events`,
ADR-0314). Rejected and other rows it does not build on have no say. Membership
templates use the same function.

An `auth_events` entry with no `state_key` is a disallowed selection, whatever its
`type` (`validate_auth_events_selection`, rooms/v11.md rule 2.2): selection names room
state, and a non-state event in an auth chain makes the state resolution walk fail.

### Unsolicited-room admission and pending outbound joins (ADR-0089)

As of 0.12.16 (FED-11), common PDU ingestion checks current local
join/invite/knock interest before allocating stream IDs, fetching missing history,
mutating caches or writing events. Remote-only, malformed, departed and banned
membership rows do not establish interest. Room metadata or a room-version
resolver cannot authorize unsolicited storage. The rejection-storage rules below
apply after this admission boundary, not to arbitrary unknown-room traffic.

Outbound joins acquire a room-scoped RAII reservation before releasing the
runtime mutex for the network exchange. Otherwise-uninterested rooms defer PDUs
in transient queues with configurable default caps of 32 rooms
(`security.federation.pending_join_max_rooms`, process-wide), 32 distinct event IDs
(`pending_join_max_pdus`) and 512KiB of JSON (`pending_join_max_size`) per room. Duplicates do not consume more capacity; overlaps and excess are
refused. Failure or exception discards the queue without storing its PDUs.

After verified initial state and local membership commit, queued PDUs pass
through the existing common sink outside every global-lock recursion level,
preserving stripe-then-global lock order. This is bounded best-effort deferral,
not a durable transaction queue. Explicit verified join-state bootstrap and
requested-backfill writers remain separate paths; an incoming PDU cannot claim
those privileges through its content. See ADR-0089 for the policy and tradeoffs.

### Phase B1: state resolution wired into ingestion (ADR-0064)

Until 0.12.13's phase B1, `resolve_state_v2` was correct in isolation (see
above) but never ran on the production inbound-PDU path: `ingest_pdu_event`
(`src/homeserver/LocalHttpRouter.cpp`) authorised each PDU against current
state only and wrote its state straight into `current_state` — two
concurrent, individually valid state events resolved as whichever arrived
last, so resolved state could diverge from every other conformant server on
the same DAG depending on delivery order.

Phase B1 (`merovingian::homeserver::state_bookkeeping`,
`include/merovingian/homeserver/StateBookkeeping.hpp`) makes state
bookkeeping — not yet the receipt-order auth checks themselves, still B2 —
spec-conformant for every event stored through `ingest_pdu_event`:

- **State before an event** is the state resolution of the after-states of
  its `prev_events`: a single `prev_event` needs no resolution, several do.
  A `prev_event` with no recorded state group fails the PDU closed
  (`federation::PduIngestionStatus::missing_prev_state`) rather than
  guessing — the event is not stored, but per spec ("Transactions") a
  transaction containing it must still return 200, since a delayed but
  legitimate PDU looks identical to one whose history has not been fetched
  yet.
- **State after an event** is its state-before plus itself, if it is a
  state event.
- Every accepted event gets a delta state group for its after-state
  (`database::create_or_reuse_state_group`, ADR-0064 phase A) and updates
  the room's forward extremities.
- **Current state** is a cache of the resolution over the forward
  extremities, recomputed after each accepted event and diffed against the
  previous cache so only changed `(event_type, state_key)` entries are
  rewritten — through the same `database::store_state` every other state
  write already used, so `state_transitions` and the existing sync
  wake-up path need no separate "state changed" plumbing.

See `docs/database-persistence.md`, "Phase B1 of spec-conformant PDU
ingestion", for the exact functions. Phase B1 completion (same 0.12.13
branch) extended this same bookkeeping to every local event-creation path
(`homeserver::store_local_event`, the choke point `persist_composed_event`
now calls) and to federated-join state seeding
(`homeserver::record_event_state_with_parent`) — see that doc section for
the full list of call sites.

A local event's prev_events and its state before are chosen together, once,
while it is composed (`homeserver::basis_for_new_event`, ADR-0225): the
forward extremities and the resolution of their states. When that resolution
fails (an extremity with no recorded state, an auth-chain event this server
does not hold, the state-resolution budget), the event is built on the newest
extremity, by this server's stream order, whose after-state reads alone, and
storing it retires every other extremity. A warning
(`event.prev_events.fallback`) names the reason. The event's state before is
then the room's cached `current_state`, not that extremity's after-state
(ADR-0373, F-40): a retired tip, or this fork's predecessors, may hold a ban or
a demotion that the cited fork lacks, and current state still holds it. The
event's state group, built from it, keeps the revocation, so neither the
`current_state` diff written with the event nor the single-extremity
`recompute_current_state` that runs after every later accepted PDU restores the
fork's older state. Its `auth_events` come from the same current state. The
recorded state can differ from what a peer derives from the cited `prev_event`
alone, and a peer can reject the event at step 5 of the receipt checks when the
sender's standing exists only on a retired tip. `state_before_event` answers
with the recorded state: for a state event with one `prev_event`, its own group
with its own key's entry from that `prev_event`'s group. Only when no extremity has a
readable state is the event refused (500, `event.prev_events.unresolvable`).
Before 0.12.48 the failed resolution refused every local event in the room,
with no log above debug.

`recompute_current_state` removes a key the resolution does not hold, and the membership row and roster follow a member
key it removes or changes. A row from outside the graph (an event with no state group that no tip's state names, such as
an outlier invite) is kept (ADR-0615).

`recompute_current_state` returns a status (ADR-0375, F-49): `resolved`, `refused`
or `write_failed`. A refusal (an extremity with no readable state, more distinct
extremity states than `max_state_groups`, the state budget, a resolution that
fails closed) leaves `current_state` as it was, logs `state.current.refused` at
warning level, and is no longer reported as success; the caller still stores the
event. Extremities that share a state group resolve as one state, so a flood of
messages citing one event costs one state, not one per message (ADR-0374). An
accepted event with no `state_key` that cites no current tip does not become a
tip once the room holds `max_state_groups` of them
(`forward_extremities_stay_bounded`); it is stored, delivered and placed
normally. An accepted event that cites no current tip also does not become a
tip once its sender's server holds `max_state_tips_per_server` of the room's
tips (`event_may_become_forward_extremity`, ADR-0602), and then writes no
`current_state` row or membership, since no tip holds its state; a message past
that limit stays a tip only in a state group a tip already holds. A server is
charged only for its own events, so a ban or a demotion from another server
still reaches resolution. One operator runs as many server names as it likes,
so the tips of senders without power, whatever their servers, also share
`max_unprivileged_state_tips` (default 128); a sender who may ban or change the
power levels (`RoomPowerJudge`) is exempt from that cap and its tips are not
charged to it; only its own server's cap applies to it (ADR-0695). `send_join`, `send_leave` and `send_knock` past the
limit are answered 503 with nothing stored. Each room remembers its last
resolved state by its sorted distinct state groups (`ResolvedStateMemo`,
ADR-0600): a PDU that leaves those groups unchanged reuses the result and still
applies it through the normal write path. A recomputation parses each stored
event once however many groups name it. Folding a change into the previous
result is not done, because state resolution is not associative (ADR-0601).
The state before an event is resolved and stored once per set of distinct prev
groups (`StateBeforeMemo`, ADR-0694): a later event naming the same groups reads
the group that holds it, every prev_event naming one group is that group, and
`record_event_state` chains the event's after-state off the group of its state
before, so a rejected or non-state event adds no rows. A freshly resolved state
before is stored as `sb:<event_id>`, a delta off a resolved group that holds no
key the resolution dropped where there is one.
While a refusal lasts each accepted
state event that is a tip still writes its own `current_state` row, so a ban applies; the
residual is that a state event resolution would have reverted can stay current
until the tips are back within budget.

A federated join makes the join event the room's sole forward extremity: every
extremity recorded before it, left from an earlier stay, is retired (0.12.48).
Kept, those made every later local event resolve the old stay's state against
the new one.

A local event, or a federated join, commits in one transaction with its
after-state group, the group mapping, the forward-extremity change and the
current state the resulting extremities resolve to
(`homeserver::store_event_with_bookkeeping`, ADR-0228). That resolution runs
before the commit, with the event standing in for itself. A refusal anywhere
writes nothing: no event, membership, group or tip.

Federated-join seeding only ever takes events for the room being joined
(FED-1, ADR-0083): `filter_send_join_events_for_room` drops every `state`
and `auth_chain` entry of the `send_join` response whose `room_id` — for a
v12 `m.room.create`, whose derived room ID — is not the joined room, before
signature checks, and `ingest_send_join_state` repeats the check before it
writes. Every remaining event passes a signature check, including one whose
sender is on our own server (verified against this server's own current and
retired keys). Auth-chain events are stored as outliers with no
`current_state` row.

### Locally composed events: size limits and membership (CSAZ-9, CSAZ-6)

`compose_signed_event` (`src/homeserver/RoomService.cpp`) returns a `ComposeResult` whose `failure` says why
no event was composed. `too_large` is the spec's "Size limits": an event `type` or `state_key` over 255 bytes
(`events::max_event_type_length_bytes`, `events::max_state_key_length_bytes`), checked before anything is
composed, or a signed event over 65536 bytes (`events::max_event_size_bytes`), measured on the signed canonical
JSON, which is the federation format the spec measures, so a request body under the limit can still be refused
once the envelope, hashes and signature are added. Every caller answers it with `413 M_TOO_LARGE` (the status Complement and sytest expect; the spec names none), carried to the
client as `OperationResult::errcode` and `LocalHttpResponse::errcode`. `createRoom` also refuses client content
that cannot fit in any event (`name`, `topic`, `creation_content`, `power_level_content_override`,
`initial_state`) before it stores the room; content that fits alone but not once signed is refused after the
room exists, with the same error.

NUL is not representable in PostgreSQL text state keys (DB-6). The shared
`events::state_key_contains_nul` admission rule is used by inbound envelope
parsing and local composition. Local composition reports `invalid_state_key`
before any stream ordering is allocated; `send_event` maps it to
`400 M_INVALID_PARAM`. `createRoom` scans the complete client initial-state
list before persisting room/bootstrap state, so a bad later entry cannot
leave earlier entries or an empty-key collision behind. Empty state keys and
ordinary Unicode remain allowed. Escaped NUL inside JSON **content** is not a
text state key and is not blanket-rejected by this policy. This is a storage-
compatibility admission constraint, not a claim that all Matrix strings
forbid NUL. The live PostgreSQL admission regression uses the real worker-
relay `handle_pdu_ingest_request` and production-wired PDU sink, with a signed
successfully persisted control. Leading/interior/trailing NUL state keys
produce no captured statements or event/state/group/graph/membership/watermark
changes, including after reopening the store. Separate positive coverage
preserves empty/Unicode state keys, escaped-NUL JSON content and binary media.
This supplies inbound storage verification, not proxy or whole-finding
acceptance. Separate real no-proxy and healthy proxy/separate-worker socket
coverage now verifies controlled NUL-path refusals and unchanged business
rows/watermarks; its transport boundary and exclusions are described in
[HTTP transport](http-transport.md#structured-errors). The choice to reject
before mutation rather than rely on SQL binding, and to preserve one-pass
path decoding without blanket payload filtering, is recorded in proposed
[ADR-0137](adr/0137-reject-nul-before-mutation-and-path-decoding.md).

`persist_composed_event` projects every `m.room.member` event it stores (ADR-0126): the `memberships` row,
`LocalRoom.members`, device-list share changes and invite metadata. That covers the membership APIs and
`PUT /state/m.room.member` alike; callers do not project on their own. The row and the invite change are a
`database::MembershipProjection` committed in the event's own transaction, with its `current_state` row
(`local_membership_projection`, DB-4, ADR-0149); `finish_local_membership` then updates the roster and
device lists, and realigns the row if state resolution left a different member event current. Inbound member
events (`send_join`, `send_leave`, `send_knock`, `/invite`, PDUs over `/send`) pass a projection the same
way, and `send_join`, `send_leave` and PDUs apply it to the roster through `apply_membership_to_roster`, which
also records the device-list `changed`/`left` rows for the local members. A join by a user of a server that had no joined member in the room sends that server every local member's device list; a join by a server that already has a member sends nothing (it has them), and the local members come from the roster's per-server group, not a scan of the accounts (`RoomMembers::members_of_server`, ADR-0706). At main's startup (never in the federation worker) `hydrate_local_database` runs `reconcile_memberships_with_current_state` before building the
roster: a row is rewritten to the current member event when it is missing, when it says `join` and the event
does not, or when the event is newer; a row newer than its event (a federated leave, an `/invite`) is kept.

### A PDU already stored is answered as handled (ADR-0285)

Before any receipt check, `ingest_pdu_event` looks the event ID up in the room it names. A copy stored in
any status (accepted, soft-failed, rejected, outlier) means this server handled the PDU when it first
arrived, so the answer is `PduIngestionStatus::already_stored`: no error entry in the `/send` response
(spec "PDU Processing Result"), no re-verification, re-authorisation or second store, no stream ordering,
and a rejected copy stays rejected. One exception: an `outlier` in a resident room that is not the current state of its
key is judged when the server of its sender delivers it (ADR-0919). The `/send` handler and main's `pdu_ingest` relay
ask even earlier, before the sender's signature is checked. The check inside `ingest_pdu_event` is repeated under the
room stripe so two transactions racing with one PDU store it once.

### Phase B2: the receipt-order auth checks themselves (ADR-0064)

Phase B1 made the state model correct; `ingest_pdu_event` still authorised
every inbound PDU against *current* state only, treated any auth failure as
a hard rejection, and rejected (rather than redacted) a content-hash
mismatch. Phase B2 runs the spec's six-step "Checks performed on receipt of
a PDU" in order (steps 1–2, format and signature, are unchanged — format
validation stays in `parse_inbound_pdu_envelope`/`authorize_federation_pdu`,
run before `ingest_pdu_event`; for a PDU relayed by a federation worker, main
re-verifies the signature itself before ingestion, ADR-0071):

- **Step 3 (hash).** `events::verify_pdu_content_hash` failing no longer
  rejects the event. `events::redact_event` (the room version's redaction
  algorithm) is applied and processing continues with the redacted form,
  which is the JSON that gets stored — `event_id`, `sender`, and every key
  the redaction rules preserve are unaffected, since redaction is exactly
  what the spec's reference-hash/event-ID derivation already treats the
  event as (v3+ event IDs never depended on the pre-redaction `content`
  anyway).
- **Step 4 (auth against the PDU's own `auth_events`).** Before running the
  auth-rule algorithm, `validate_auth_events_selection` enforces the spec's
  "Auth events selection" list — the permitted `(type, state_key)` pairs an
  event's `auth_events` may name (create unless v12-implicit, current
  power_levels, the sender's own member event, and for `m.room.member`
  additionally the target member, join_rules, third_party_invite, and the
  restricted-join authorising member, each conditioned on the requested
  membership; join_rules only for join, invite and knock). Events this
  server creates follow the same list (`auth_events_for_room`, and the
  `make_join`/`make_leave`/`make_knock` templates), since a conformant server
  rejects any entry it does not name (0.12.13: leaves and bans used to carry
  join_rules). v12 (MSC4291, rooms/v12.md rule 3.2) is a hard **MUST NOT**:
  the create event is implicit in the room ID, and a v12 event naming it in
  `auth_events` is rejected, not merely warned about — this is enforced
  exactly as written, with no leniency for a "harmless" redundant reference.
  A named entry of a disallowed
  type, a duplicate `(type, state_key)`, or one from a different room is a
  rejection. An entry
  this store has no event for at all is `missing_prev_state` (the same
  "awaiting backfill" gap as a missing `prev_event`), not a rejection —
  phase C's fetch-then-request-state is what resolves it. Once selection
  passes, the auth map is built from the *named* events (fetched from the
  store), not current state — `build_pdu_auth_event_map` generalised to
  `build_auth_event_map_from_entries` so the same code builds this map, the
  state-before map, and the current-state map from whichever flat state
  snapshot each step needs.
- **Step 5 (auth against the state before the event)**, using phase B1's
  `compute_state_before`. Failure rejects, same as step 4. A `prev_event` held
  under another room, or mapped to another room's state group, is refused
  outright and never fetched or retained (ADR-0583).
- **Step 6 (auth against current state).** Failure here does not reject —
  spec "Soft failure": the event is stored, given an after-state group, and
  takes part in state resolution as normal, but it is never a forward
  extremity and never relayed to clients (see "Client-delivery filtering"
  below) — except that a soft-failed *state* event which resolution later
  admits into current state is shown to clients in the state section as
  usual.

**Rejected and soft-failed events are both stored** — this is the one place
phase B2 changes behaviour that was previously "at least safe": before this
phase, a step-4/5 auth failure returned early without persisting the event
at all, which broke the spec requirement that later events referencing a
rejected event can still be authorised against it. `record_event_state`/
`record_event_state_with_parent` (`StateBookkeeping.hpp`/`.cpp`) gained an
`accepted` flag (default `true`, so every phase-B1 caller is unaffected):
`false` still creates/reuses the event's after-state group and maps the
event to it (so `compute_state_before` can still resolve a later event's
`prev_event_ids` through it), but
`database::update_forward_extremities`'s own `accepted` gate (already
built for exactly this in phase B1's schema work) skips updating
extremities — neither a rejected nor a soft-failed event is ever a forward
extremity. What differs between the two is the after-state passed in: a
rejected event's after-state is `state_before` unchanged (spec: "state...
calculated as normal, except not updating with the rejected event"); a
soft-failed event's is the normally-computed `compute_state_after` result
(spec: "participate in state resolution as normal"), so a later accepted
event chaining off it correctly propagates its state through
`recompute_current_state` if resolution ever admits it.
`PersistentEvent::status` (`"accepted"|"rejected"|"soft_failed"|"outlier"`,
added in phase A but never set to the first two before this phase — the
0.12.12 security-audit finding that motivated this ADR) is set accordingly
at ingest time.

**Client-delivery filtering.** Every path that serves room timeline events
excludes `status == "rejected"` and `status == "soft_failed"`: `/sync`
(`ClientServerRuntime.cpp`), MSC4186 sliding sync
(`sync/SlidingSyncRoomBuilder.cpp`), `GET .../messages`, `GET
.../context/{eventId}` (both its `events_before`/`events_after` window and
the target-event lookup, which 404s the same as a nonexistent event id),
`GET .../event/{eventId}` (same 404), and search. Current-state delivery
(the `/sync` `state` section, `required_state` in sliding sync) is driven
entirely by `current_state`/`recompute_current_state` and is untouched by
this filter, so a soft-failed state event resolution admits is still
delivered there. Federation-facing reads
(`src/federation/EventQuery.cpp`: `/event/<id>`, `/backfill`,
`/get_missing_events`) are deliberately not filtered by event status, matching the spec:
`/event/<id>` may return a soft-failed event, and `/backfill`/
`/get_missing_events` only return one when the request itself references
it — which those endpoints' existing depth/reference-driven scans already
satisfy without a status check. They are filtered by server-level history
visibility instead (see "Federation reads and history visibility" below).

**Transactions.** A transaction containing a mix of accepted, rejected, and
soft-failed PDUs still returns 200 with per-PDU accounting (spec: "If an
event in an incoming transaction is rejected, this should not cause the
transaction request to be responded to with an error response").
`PduIngestionStatus` gained `soft_failed`, threaded through the worker IPC
status mapping (`src/homeserver/WorkerPool.cpp`,
`src/federation_worker/WorkerEventLoop.cpp`) and the `/send` transaction
per-PDU switch (`src/federation/InboundRequest.cpp`) alongside the
existing `missing_prev_state`.

**Dead plumbing removed.** `PduStateConflictContext`,
`PduIngestionResult::state_conflict`, `StateConflictResolver`,
`ResolvedStateApplier`, `runtime.federation.state_conflict_resolver`, and
`federation::apply_state_resolution_v2` are gone — ADR-0064 identified them
as unreachable (nothing ever set `state_conflict`, so the resolver was
never invoked). `PduIngestionStatus::rejected_state_conflict` stays defined,
unused by any production sink, purely so the worker IPC wire format remains
a stable exhaustive set. `resolve_state_v2` itself is untouched: phase B1's
`compute_state_before`/`recompute_current_state` remain its only callers.

**Membership acceptor.** The membership-acceptor path
(`send_join`/`send_leave`/`send_knock` acceptance) runs the same
auth_events, state-before and current-state three-way check, and redacts on a
content-hash mismatch instead of rejecting — see `src/federation/AGENTS.md`.

### Phase C: backfill of missing PDU references (ADR-0064)

Phase C closes the gap left by phases A and B: an inbound PDU whose
`prev_events` or `auth_events` are unknown to this server is no longer
returned as `missing_prev_state` and forgotten (and, until R03, lost for good). Instead, `ingest_pdu_event`
checks for missing references and, when the PDU envelope carries an origin,
fetches them from that origin before retrying the PDU.

* `collect_missing_pdu_references` distinguishes two failure modes:
  `auth_events` that are absent from the persistent store, and `prev_events`
  that are absent or exist but have no recorded after-state group. A
  `prev_event` without a state group cannot be used as a state-before anchor,
  so it is treated as missing.
* If any reference is missing, the room stripe lock and the runtime mutex are
  released (via `RuntimeLockRelease` and a scoped stripe-lock reacquirer) and
  `backfill_missing_pdu_references` performs outbound federation calls while the
  server remains unlocked for other rooms.
* The backfill strategy is `/_matrix/federation/v1/get_missing_events/{roomId}`
  first, then per-event `/_matrix/federation/v1/event/{eventId}`. The request
  names the PDU being placed as `latest_events` (the spec's "event IDs to retrieve
  the previous events for"; the origin walks back from it and does not return it)
  and up to ten of this server's forward extremities in the room as
  `earliest_events` (the spec's "latest event IDs that the sender already has").
  It asks for up to 20 events; the whole PDU is allowed
  at most 16 general outbound calls by default. Snapshot materialisation has a separate 256-call default, and the entire recovery shares a 512-call budget and 45-second deadline for further work/HTTP timeouts. These configurable caps prevent a malicious or delayed origin
  from driving unbounded outbound work.
* Every fetched event is verified independently: content hash (mismatch
  redacts), Ed25519 signature, the `auth_events` selection check, and
  authorisation against its own `auth_events`. A fetched event whose own
  `prev_events` still lack state groups is not stored yet; its own state-before
  cannot yet be computed, so it cannot safely serve as an anchor for another
  event. It is *held* for the rest of that recovery (`HeldPdu`, never persisted,
  bounded by `max_missing_events` plus the general call cap): it is not fetched
  twice, it names the gap the state snapshot is asked about (below), and it is
  placed, verified from scratch, once the history under it is in. Because of
  that, the `/get_missing_events` results are handled in
  ascending `depth` order, not in the order the origin listed them, so a
  parent is stored before any child that names it. An
  `/event/{eventId}` response (per-reference or `/state_ids` snapshot) is kept
  only if its ID, computed under the room version, is the one requested.
* An event whose `auth_events` all resolve but are not a permitted selection,
  name a `rejected` event (room version auth rule 2.3) or deny the event is
  **stored as `rejected`**, with an after-state equal to its state-before, not
  dropped (spec "Rejection": later events "that reference rejected events
  should be allowed if they still pass the auth rules"). It never alters state
  and is never a forward extremity, but an event naming it as a `prev_event` can
  be placed. An `auth_event` this server cannot resolve at all stays a gap and the
  event is still dropped.
* A verified event is stored as `status == "outlier"` with a recorded
  after-state group (`accepted=false`). Outliers participate in later state
  resolution and can become `prev_events` for subsequent PDUs, but they never
  become forward extremities on their own.
* If a `prev_event` still has no state group, `backfill_state_ids_snapshot`
  asks the origin for `GET /_matrix/federation/v1/state_ids/{roomId}` at the
  nearest `prev_event` that nothing fetched can supply (`state_snapshot_targets`):
  a missing `prev_event` that was fetched but could not be placed is not the
  gap, what lies before it is, so the walk goes back through the held PDUs and
  asks there (at most 65,536 IDs in each list by default, a 131,072-unique-event
  cap, and a shared 256-call snapshot budget). Once the snapshot is in, the held
  PDUs are placed oldest first. Every named event not already stored (auth chain
  first, then the state events) is fetched with `GET /event/{eventId}`, all of
  them before any is stored, so a chain the origin cannot supply ends the attempt
  with nothing stored, and is then verified and stored in ascending depth. A
  named event whose own `prev_events` have no state is verified against its own
  `auth_events` only and stored as an outlier (ADR-0069, ADR-0070). Only if its
  auth events are not stored either does the last resort
  `GET /_matrix/federation/v1/event_auth/{roomId}/{eventId}` run, for the whole
  auth chain at once; a peer that does not serve it ends the attempt, fail
  closed. An `/event_auth` entry skips
  verification only if it is the very event already stored under its
  `"event_id"` field (equal reference hash); a matching field alone proves
  nothing, since the origin writes it. The snapshot is refused if it
  names an event from another room, an event that fails against its own `auth_events`, a non-state event, or
  a duplicate `(type, state_key)`. No list is used when the state can be computed from the events already here
  (ADR-0917). The missing event is then authorised against the verified snapshot as its state-before.
* An event verified only against its own `auth_events` has an unknown
  state-before, so it is stored as an outlier **with no state group**
  (ADR-0070). A PDU that names it as a `prev_event` therefore triggers the
  `/state_ids` fallback at that event rather than being authorised against a
  state derived from the event's `auth_events`. Once a verified state before a
  stored group-less event is known and the event passes auth against it, it
  gains a state group and keeps its status (until its own server delivers it, ADR-0919).
* A list is one server's word (ADR-0917, ADR-0918). A state that rests on one is marked by the `sa:` prefix of its state
  group ID, as is everything derived from it, and an event is never rejected for it. An event such a state denies is
  judged again on what this server holds and on the newer memberships and power levels of the event's own auth chain;
  if that does not allow it either it is soft failed. An event the state denies that this server computed itself is
  rejected as before.
* An event whose signature does not verify with any key this server can get is never stored, and does not stop the
  events above it (ADR-0956). The state is then asked at the lowest held PDU that builds on it, and at the received PDU
  itself when that one cites it (`place_above_unverifiable`, `fetch_listed_state`). A list that names such an event is
  used without it, with the event this server holds for its key, unless the event is one of the listing server's own.
  The list stands in for the unverifiable `prev_events` only: it is resolved with the states after the known ones, and a
  key it leaves out keeps the known event (`compute_state_before_with_list`), so an event that takes the place of the
  extremities it cites also carries their state. While the key is still looked up outside the recovery the PDU stays
  retained, for at most three failed retries.
* If references remain missing after the capped attempt, the original PDU is not applied (and
  not stored in `events`), but it is no longer forgotten: see "Retention of unresolved PDUs"
  below. Fail-closed is preserved; backfill only turns a *resolvable* gap into accepted
  history.

### Retention of unresolved PDUs (R03, ADR-0165)

Spec: server-server-api.md "Transactions" (the `200` maps each PDU to its processing
result; a PDU with no error "can be considered successfully handled", so the sender does
not resend it) and "Backfilling and retrieving missing events".

Before R03 a PDU that stayed unresolved after the capped backfill was counted and
forgotten while its transaction was answered `200` and deduplicated, so the event was lost.
Now, at each of the three places `ingest_pdu_event` used to return `missing_prev_state`
after admitting the PDU (references still missing after backfill, an `auth_event` with no
recorded event, a `prev_event` with no state group), `defer_unresolved_pdu` writes the
envelope exactly as it would have been stored to `deferred_pdus` with its origin and the
status is `PduIngestionStatus::deferred`. The pending-federated-join queue
(`pending_federated_joins`) is a separate, in-memory deferral and is unchanged.

* **`/send` result.** `deferred` has no entry in the response's `pdus` map: the PDU is held,
  so it is handled. `missing_prev_state` (not retained: no origin to fetch from, or a bound
  was hit) gets an `error` entry for its event ID, because nothing will retry it. Both are
  counted separately in the `transaction.accepted` diagnostic (`pdu_deferred`,
  `pdu_missing_prev`) and audited (`federation.pdu_deferred`,
  `federation.pdu_missing_prev_state`). The worker relay carries `deferred` as a string
  over IPC both ways.
* **Recovery permit.** A recovery needs a place (`PduRecoveryPermit`), given at once or refused: a quarter of
  `federation.worker.relay_threads`, at most 8, for requests and 4 for the retry job, one per registered domain. Without
  one the PDU is retained and nothing is fetched. The PDUs of one request share one `backfill.timeout` (ADR-0949).
* **Bounds.** 500 retained PDUs per room, 2,000 in total, 32 MiB of JSON in total. At a limit the domain that holds most
  gives way to one that holds less, and the server of an event's sender takes over a PDU another server sent first
  (ADR-0896). A PDU is dropped after 24 hours or 10 retries that did not place it (`federation.pdu_deferral_expired`).
  See `docs/database-persistence.md`.
* **Retry.** `homeserver::retry_deferred_pdus` (`src/homeserver/DeferredPduRetry.cpp`), run by `DeferredPduRetryJob`
  (four threads of its own, started in `main.cpp` after the dispatcher), rebuilds each due PDU's envelope
  (`federation::rebuild_inbound_pdu_envelope`, with the room version the room resolves to now) and sends it through the
  production PDU sink. The sending domains take turns, and a server that did not answer is passed over while it is
  paused. Accepted, soft-failed, rejected and invalid outcomes remove the row (the first three store the event). A retry
  that this server had no room for costs no attempt; anything else counts one and schedules the next from 30 s, doubling
  to 1 h. No lock is held across the call. Accepting a PDU makes due the retained PDUs of that room whose JSON names it
  and wakes the job (`HomeserverRuntime::deferred_pdu_retry_wake`).
* **Signatures.** The sender's signature was verified before the row was written, and a
  retry re-enters after that step. The table is written only by `ingest_pdu_event`.

The membership-acceptor path does not yet run this backfill step — see the
`src/federation/AGENTS.md` residual note and the threat-model entry for phase C.

### State at a requested event

The inbound federation `GET /state/{roomId}` and `/state_ids/{roomId}` endpoints
return the room state resolved *as of* the required `event_id` query parameter —
the state prior to the changes that event itself induces. The answer is the state
this server *recorded* (ADR-0064 state groups), never a walk of the event graph
(F-25, F-26, ADR-0363): `federation::state_before_event` reads the event's own group
when the event is not a state event or was rejected (its state before equals its state
after); for a state event with one `prev_event`, its own group with its own key's entry
from that `prev_event`'s group (which is that group for any event but a fallback one,
ADR-0373, and that group alone for an event with no group of its own); and for a state
event with several `prev_events` the resolution `compute_state_before` makes at ingestion, under a
lower auth-walk budget (ADR-0365). A rejected event is therefore never in the answer, a
soft-failed one is where resolution admitted it, and sender-chosen depth decides nothing.
It fails closed: an event with no recorded state (an outlier, or the state before a
federated join's own event), a broken group chain, a group naming an event this store lacks
or a rejected one, or a resolution over its budget is answered `404 M_NOT_FOUND` ("the
server doesn't know about the state at that event"). The cost of a request is the state
groups on at most two chains plus the size of the state, not the length of the room's history. The
auth chain is bounded at `max_state_auth_chain_events` (65536) and a longer one is refused
with `502 M_TOO_LARGE`, never cut (ADR-0364). An answer over 64 MiB of stored event JSON
(`max_state_answer_event_bytes`) is refused in the same way, and so is `/event_auth` (ADR-0935).
When `event_id` is absent the handler rejects the request with
`400 M_MISSING_PARAM`; an `event_id` that is unknown, or that belongs to another
room, answers `404 M_NOT_FOUND` (there is no fallback to the current state, 0.12.15).
Both endpoints, like `/event`, `/backfill` and `/get_missing_events`, answer
`403 M_FORBIDDEN` to a server with no joined user in the room unless the room is
`world_readable` (`federation::origin_may_read_room`). `/get_missing_events` walks
`prev_events` breadth-first from `latest_events`, never returning or crossing
`earliest_events` or the latest events themselves, skipping events below `min_depth`,
and returns oldest first. The request `limit` defaults to 10 and is capped at
`security.federation.query.max_missing_events_pdus` (default 100, range 1..1000).

**Federation reads and history visibility.** The S2S API defines no history visibility
between servers, so `/event`, `/backfill` and `/get_missing_events` apply the
client-server "Room History Visibility" settings to the requesting server (owner decision
2026-10-29). For each returned event, `ServerEventFilter`
(`src/federation/EventQuery.cpp`) reads the room's state at that event from the event's
state group (ADR-0064), never the current state, and the event is sent in full when the
`m.room.history_visibility` in that state is `world_readable`, or `shared` (the default when
absent) and a user of the origin is joined in that state or joined now (ADR-0585), or `invited`
and a user of the origin is invited or joined, or `joined` and a user of the origin is joined. Otherwise it is the room version's redaction of the stored event
(`events::redact_event`): content stripped, `signatures`, `hashes`, `prev_events`,
`auth_events`, `depth`, `sender` and the event ID kept, so the receiver can verify the
signature and place the event in its graph; nothing is dropped. The state is the state
after the event, so an `m.room.history_visibility` event is judged under the setting it
carries and the join or invite of a user of the origin is visible to that origin. An event
with no state group (an outlier) or a broken group chain is redacted. `/state`,
`/state_ids` and `/event_auth` are not filtered: state events are part of the room's
authorisation and a joining or catching-up server needs them whole to compute state and
authorise events. The `origin_may_read_room` gate still runs first.

The client-server `GET /rooms/{roomId}/context/{eventId}` endpoint populates its `state` field
(`federation::resolve_state_entries_at()`, which gives the type and state key of each event, so that
a reader need not parse it) with the room state at the last event the response actually returns,
rather than the room's current state, per CS API: "The state of the room at the last event
returned." That is the event's *own* recorded group (ADR-0363), the state after it: a state event's
own change is in it, a rejected event's is not. An event with no recorded group, or a group that
cannot be served whole, gives an empty `state` (never a walk, never current state). It reads one
group chain under `runtime.mutex` and resolves nothing. `GET /rooms/{roomId}/messages` was not
changed: its `state` field is spec'd around chunk-relevance/lazy-loading, not a DAG position, so
this reconstruction does not apply to it in the same way; see `docs/todos/capability-gaps.md` for
that tracked divergence.

## Redaction

### Applying redactions (CSAZ-11)

`events::redaction_target` reads the event a redaction names (`redacts` at the top level before room
v11, in `content` from v11) and `events::judge_redaction` decides whether the redaction applies, per
rooms/v3.md to v12.md "Handling redactions": the sender's power level is at least the redact level
(default 50; room creators in v12 have an infinite level), or the sender's domain equals the original
event sender's domain. A redaction of `m.room.create` never applies: before v11 the algorithm would
strip `room_version`, which the server reads from that event.

`homeserver::reconcile_redactions_for_event` (`src/homeserver/RedactionService.cpp`) runs for every
event the main process stores, through `PersistentStore::redaction_observer`, and once at startup
(`reconcile_all_redactions`). It judges the redactions involving that event, and judges again once the event's
state group is recorded. A redaction applies by power level only when the sender meets the redact level in
both the state before the redaction and the current state; the power levels it cites in `auth_events` do not
count, and state this server cannot read grants nothing (ADR-0586). When one applies, the target's stored
JSON is overwritten with `redact_event`'s output (`database::replace_event_json`): the original content is
deleted from the database, not kept aside, and every read path, `/_matrix/federation/v1/event` and backfill
included, serves the redacted form. `hashes` and `signatures` are kept by the algorithm, so receiving servers
still verify the redacted event. A redaction whose target is unknown is held; it stays "withheld"
(`PersistentStore::redactions`, derived from `events`, rebuilt after hydration) and clients are not sent it
until it applies. `sync::HistoryVisibility::can_see` is the one check every client read path shares.

Clients are served `unsigned.redacted_because` on a redacted event (`database::attach_redacted_because`,
called by `client_event_with_id` and the sliding sync builder) and `redacts` in both locations on a redaction
event (`database::add_redaction_compat`, rooms/v11.md).

### `unsigned` is never stored from a remote server, and never served from a stored copy (ADR-0402)

`unsigned` is outside the content hash, the reference hash and every signature, so the server that relayed an
event chose it. Every path that stores a received PDU removes it first (`events::without_unsigned`,
`events/UnsignedData.hpp`): `parse_inbound_pdu_envelope`, `verify_and_store_backfilled_event`, the `send_join`
state and auth-chain writer, a knock's stored `knock_room_state`, the inbound invite handler and the signed
`make_join`/`make_leave`/`make_knock` template. The event ID, content hash and signatures are unchanged by it. A
client's `unsigned` is built from what this server computes (`replaces_state`, `redacted_because`, and the viewer's
`transaction_id`, `membership` and `prev_content` through `sync::ViewerEventUnsigned`), in `client_event_with_id`
and in sliding sync alike, never from a stored copy with a list of keys removed. `age` is not served.
`without_unsigned_json` skips the parse only for text that holds neither `"unsigned"` nor a `\u` escape, because a key
written as `unsigne\u0064` decodes to `unsigned`; the `GET /event` answer without a `pdus` wrapper is re-serialised as
canonical JSON, so stored remote events are canonical bytes (C43, ADR-0710).

### The algorithm

The redaction engine retains top-level keys and event-content keys according to
the supported room-version policy split (room v1–v10 vs v11+). Two room-version
policy flags refine this further:

- `create_event_is_room_id` (MSC4291, room v12): the `m.room.create` event has no
  `room_id` — the room ID is the create event's reference hash — so redaction
  drops a `room_id` from the create event. This keeps the create event's reference
  hash and signing payload byte-for-byte identical to a conformant peer's; leaving
  `room_id` in caused Synapse `send_join` to reject the create event with
  `BadSignatureError`. Every other event, and all earlier room versions, retain
  `room_id` as a protected top-level field.
- `privilege_room_creators` (MSC4289, room v12): the create event sender and the
  users listed in `content.additional_creators` hold an effectively infinite power
  level in the authorization rules, overriding any integer in `m.room.power_levels`.
  Because that privilege is implicit, creators MUST NOT also be listed in
  `m.room.power_levels` `content.users` for v12+ rooms — a conformant peer (e.g.
  Synapse) rejects a power_levels event that names a creator with
  `Creator user ... must not appear in content.users`. `create_room` therefore
  omits the creator and `additional_creators` from the emitted `users` map (and
  strips any that arrive via `power_level_content_override`) for room version 12+,
  while pre-v12 rooms keep listing the creator at level 100.

Room-version conformance is covered by the suites under `tests/conformance/`: the room version table
(`test_room_version_table_conformance.cpp`), PDU format, redaction, state resolution, the event graph
(`state_ids`/auth chain) and the event authorization rules (`test_event_auth_rules.cpp`). New room-version
behaviour adds scenarios to those files.

The 0.12.18 operational recovery/query settings are documented in [operator budgets](user-manual.md#operational-budgets). Calls consume budgets even on failure; exhausting a call budget blocks another fetch but does not discard its successful final response. Deadline checks between steps do not preempt synchronous discovery, signature verification or database work already in progress. Increasing these bounds cannot restore an ordinary unresolved PDU that was never retained.

## Third-party invites over federation (ADR-0484, ADR-0485)

`PUT /_matrix/federation/v1/exchange_third_party_invite/{roomId}` and `PUT /_matrix/federation/v1/3pid/onbind` turn an
identity server's third-party invite into a real `m.room.member` invite.

- **Exchange** (X-Matrix authenticated; the caller must be the server of the invited user). The proxy answers it in main,
  never a worker. `parse_third_party_invite_exchange` checks the body (`type` `m.room.member`, `membership` `invite`,
  `room_id` equal to the path, valid user IDs, a bounded `signed` with `mxid`, `token` and `signatures`).
  `homeserver::exchange_third_party_invite` then requires the sender to be a joined user of this server, takes the
  `display_name` from the room's own `m.room.third_party_invite`, refuses a user already joined or banned, composes the
  event and lets the authorisation rules (rule 4.3.1) check the token, the sender, `signed.mxid` and that a signature in
  `signed` verifies against a key of the room's third-party invite. An invitee of another server is offered the invite as
  `invite_user` does. `key_validity_url` is never fetched.
- **onbind** (no authentication, as the spec says). Main answers it by exact path. At most 32 invites are read; an entry
  not about the bound user is dropped; the request draws one ADR-0079 outbound slot and one deadline; an unknown user is
  answered like a known one. Each invite is exchanged here when the sender is a user of this server, and otherwise
  requested from the sender's server with a signed `exchange_third_party_invite`.
- Tests: `tests/conformance/test_third_party_invite_exchange_conformance.cpp` (a good signature invites; a signature by
  another key, a changed object, another `mxid`, an unknown token and another sender are each refused),
  `tests/integration/test_third_party_invite_flow.cpp`, `tests/unit/test_third_party_invite_parsing.cpp`.

## Sticky events (MSC4354, ADR-0853, ADR-0854)

A locally composed sticky event carries two top-level fields, `sticky` and `msc4354_sticky`, both `{"duration_ms": N}` with
N as the client gave it. `compose_signed_event` adds them from a typed parameter (never from a client's own top-level
keys) before the content hash, the reference hash and the signature are computed, so all three cover them. They are not
among the keys any room version's redaction keeps, so a redaction removes them, and the event's `sticky_events` row is
deleted when the redaction is applied. `events::sticky_duration_of` is the one reader (state events and malformed or
disagreeing fields are not sticky) and `events::sticky_expiry_ms` the one expiry function. `homeserver::record_sticky_event_of_pdu`
writes the row of a persisted PDU; the send path calls it after persisting.
