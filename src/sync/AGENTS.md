# src/sync/ — Sync Module

Implements `/sync` (CS API v3), MSC4186 Simplified Sliding Sync (`/sync/v3` unstable),
sync filtering, stream tokens, and the sync notifier.

Spec authority:
- `/sync`: ../../docs/matrix-v1.19-spec/client-server-api.md#syncing
- Sliding sync: MSC4186 (unstable, `/_matrix/client/unstable/org.matrix.simplified_msc3575/sync`)

## Key files

| File | Responsibility |
|---|---|
| `StreamToken.cpp` | Encode/decode stream ordering tokens; used for `since=` / `next_batch` / `from=` parameters |
| `ToDevicePosition.cpp` | Encode/decode the sliding sync `to_device` extension's position with its stream token epoch; exact decimal parse (ADR-0592) |
| `SyncFilter.cpp` | Parse and apply sync filter arguments (event type filters, room filters, timeline limits); `PreparedRoomEventFilter`, the same rules over hash sets and a sorted prefix list for a caller that judges many events (`POST /search`, ADR-0332). A change to the rules in `event_passes_filter` / `room_passes_filter` goes into both; `test_prepared_room_event_filter.cpp` holds them equal |
| `TypePattern.cpp` | `type_pattern_matches`: the `*` wildcard (anywhere, any number of times) of `types` / `not_types`, iterative with no backtracking (ADR-0541); the one matcher both filter paths use |
| `SyncNotifier.cpp` | Broadcasts new events to waiting long-poll sync requests; handles the `timeout=` wait |
| `ParkedPollRegistry.cpp` | `ParkedPollRegistry`: parked long-polls (an opaque `ParkedPoll` each) indexed by user and by deadline, one thread that resumes woken and expired ones through a callback; mutex is a leaf; owned by `SyncNotifier` (ADR-0569) |
| `TimelineWindow.cpp` | `newest_timeline_window`: a classic `/sync` room's timeline, read newest first through the room index, stopping when full and after `max_timeline_rows_skipped` rows not taken (ADR-0616) |
| `TimelineEventSelector.cpp`, `RoomPageWalk.cpp` | Whether an event of a timeline is for the user (filter, ignore list, history visibility), and one walk that fills a page of `/messages`, `/context` or `/initialSync`; both charge an `EventReadBudget` (ADR-0977) |
| `RelationsPage.cpp` | `read_relations_page`: a page of `GET /relations`, chosen from the relation index of `EventTable` and ended by `RoomPageWalk` (ADR-0990) |
| `SlidingSyncParser.cpp` | Parses MSC4186 request body (list operators, range, required_state, etc.) |
| `SlidingSyncPos.cpp` | `encode_sliding_sync_pos` / `decode_sliding_sync_pos`: a sliding sync `pos`, a stream token and an optional `.<page>` read strictly (ADR-0862); `decode_sync_position_token`, a stream token or a bound `pos` as a pagination token (ADR-0866) |
| `SlidingSyncRequestLookups.cpp` | `SlidingSyncRequestLookups`: one per sliding sync request, learns the caller's joined, invited, knocked and departed rooms (own membership rows; `include_departed_rooms` decides which departed ones a list holds, ADR-0867), encryption and room type (state index), `m.direct`, favourites and read markers (the user's own receipt rows per room, through the receipt index, ADR-0737), and the `by_recency`/`by_name` keys per room (ADR-0666; `recency` reads at most 1000 rows and 128 KiB of their JSON, ADR-0655), each once; every list and `build_room_response` reads it (ADR-0665) |
| `InviteInRoomState.cpp` | `invite_in_room_state`: the invite of a user that the state of a room held here has, for one without a stored record (ADR-0965); `/sync` and sliding sync judge and show it from there |
| `SlidingSyncRoomList.cpp` | Builds the ordered room list for a sliding sync response |
| `SlidingSyncRoomBuilder.cpp` | Constructs per-room response data (timeline, state, heroes) |
| `AccountDataEvent.cpp` | `AccountDataEvent`, a row of account data copied as text, and `account_data_event_json`, its JSON with the content as text; shared by `/sync`, sliding sync and `/initialSync` (ADR-0932) |
| `SlidingSyncExtensions.cpp` | MSC4186 extensions (to_device, e2ee, account_data, typing, receipts) |
| `RoomAccess.cpp` | `room_access_for()`: classifies a user's current membership of a room as joined / invited / none; `room_access_index()`: the same answer for all of a user's rooms in one pass |
| `ReceiptVisibility.cpp` | `receipt_visible_to()`: the one rule deciding which viewers may see a stored receipt |
| `ReceiptContentBuilder.cpp` | `ReceiptContentBuilder`: the one builder of an `m.receipt` event's content (with `thread_id`), shared by `/sync` and sliding sync |
| `BundledAggregations.cpp` | `BundledAggregations`: the one builder of `unsigned.m.relations` (`m.replace`, `m.thread`, `m.reference`) for an event served to a client (ADR-0430) |
| `SlidingSyncConnectionKey.cpp`, `SlidingSyncConnectionTable.cpp`, `SlidingSyncStateSize.cpp`, `SlidingSyncWindows.cpp` | The kept sliding sync connections: their keys, the table with its idle index and its byte limits, what one keeps, and the compact list windows (ADR-0663, ADR-0975) |
| `ExtensionScope.cpp` | `extension_scope_rooms`: the rooms a sliding sync extension's MSC4508 `lists` and `rooms` keys put in scope (absent all, `[]` none, `"*"` all; `rooms` reaches only the request's subscriptions; ADR-0858). `joined_extension_scope_rooms` keeps the joined ones, over an `ExtensionScopeSource` (the response's list windows and subscriptions); typing, receipts and sticky_events all serve through it (ADR-0861). `enters_typing_scope`, `receipt_floor_for`, `enters_receipts_scope` and `account_data_floor_for` read the connection's `ExtensionScopeHistory`, each shared by the builder and the long-poll check (ADR-0863, ADR-0869) |
| `StickySelection.cpp` | `sticky_candidates_of_room` (a room's unexpired sticky rows that are accepted events of it and not withheld redactions, through the sticky table's room index) and `select_sticky_for_sync` (pure: bound, position, ignored senders, exclusions, limit; ADR-0855) |
| `ViewerEventUnsigned.cpp` | `ViewerEventUnsigned`: adds the requesting user's `unsigned.membership` and, for the sending device, `unsigned.transaction_id` to a client event |
| `ReadMarkers.cpp` | `ReadMarkers`, `read_markers_for()`, `event_thread_id()`: where a user has read up to, unthreaded and per thread; `event_relates_to()`: whether an event's relation chain reaches an event within 3 hops (ADR-0746) |
| `EventReadBudget.cpp` | `EventReadBudget`: the bytes and rows the unread reads of one request, or the push badges of one lock hold, may spend, and the relation (`EventRelation`) of each thread parent they read (ADR-0904) |
| `HistoryVisibility.cpp` | `HistoryVisibility`: the one per-request filter deciding which room events a user may see (Room History Visibility rules, state at the event, fail closed) |
| `ResolvedState.cpp` | `resolved_state_at`, `resolved_state_changes`, `resolved_state_event_at`: a room's resolved state as of a sync position, the exact delta between two, and one key's value, rebuilt from the current state and `PersistentStore::state_change_log` (ADR-0827). Each entry names its event's type and state key, so nothing is parsed to learn them (ADR-0936) |
| `RoomReadAccess.cpp` | `room_read_access_for()` / `room_state_entries()`: the one predicate deciding which room state a user may read (current, as of departure, or none); the overload taking the user's own `PersistentMembership` row never walks the room's rows, and `room_state_event_id()` reads one key of that state by index. `room_state_entries()` gives each event's type and state key with its ID: choose by those, never by parsing the events (ADR-0936) |
| `SlidingSync.hpp` (header-only) | Core sliding-sync connection-state, request and response types shared by the files above |
| `DeviceListDelta.cpp` | Device-list `changed` / `left` deltas for `/sync` and the e2ee extension |

## Stream token format

`next_batch` and `since` for `/sync` are `StreamToken`s, and a sliding sync `pos` is one with an optional page
(below): lowercase hex components `<event_ordering>_<membership_ordering>_<sync_stream_id>` and, when the database has one (always, in production),
`_<epoch>`. The epoch is the database's stream token epoch (ADR-0592): a random value drawn at first start and
replaced by `merovingian-server --after-restore`. A token whose epoch is not the store's (`stream_token_epoch`),
including one with no epoch, is foreign whatever its positions: `/sync` serves it as an initial sync, sliding sync
answers `400 M_UNKNOWN_POS`, `/keys/changes` reads it as the start (`from`) or the current position (`to`). The
sliding sync `to_device` extension's `since`/`next_batch` is a `ToDevicePosition` (`<decimal stream id>_<decimal
epoch>`, `ToDevicePosition.hpp`), and one from another epoch acknowledges nothing. Any token that lets the
server delete or skip something carries the epoch and is compared with the store's before it is trusted; a
pagination token (`/messages`, `/relations`, `prev_batch`), which only names where to read from, does not.

The next sync acknowledges the to-device messages of this answer, and the server deletes them. So never answer with a
message as `{}`, or without one, because a parse was refused for want of memory (`ParseError::memory_unavailable`,
ADR-0910): throw, as `to_device_content`, `parse_content` and `sliding_sync_ext_to_value` do. The dispatcher answers 429
and the client asks again with the position it has.

A sliding sync `pos` is a `SlidingSyncPos` (`SlidingSyncPos.hpp`, ADR-0862): the stream token, then `.<page>` when the
page is not 0. A response that delivers sticky events while no stream advanced carries the request's page plus one, so
the next request acknowledges it rather than reading as a retry; every other response has page 0. The page names a
response only: every stream comparison reads the token. Read a `pos` with `decode_sliding_sync_pos`, never
`decode_stream_token`, and never put a page on a classic `/sync` token.

On the wire a `pos` is bound to the user and device it was issued to (ADR-0866): `bind_sliding_sync_pos`
(`homeserver/SlidingSyncPosBinding.hpp`) appends a keyed hash, and the handler unbinds a request's `pos` before decoding
it; one that does not unbind is `400 M_UNKNOWN_POS`. The connection state keeps the unbound position. A pagination
endpoint that accepts a `pos` (`/messages`, `/relations`, `/keys/changes`) reads it with `decode_sync_position_token`,
which takes the position and does not check the hash.

For `/messages` and timeline `prev_batch`, the token is a plain stream-ordering integer.
Use `StreamToken.hpp` — never parse or construct tokens manually.

A token is unauthenticated client input: decoding it proves nothing about who issued it. It never moves
server-wide state. A classic `/sync` token ahead of any stream is served as an initial sync; a sliding sync
`pos` ahead of one gets `400 M_UNKNOWN_POS`. `allocate_sync_stream_id` is the only thing that raises the
counter, and it throws rather than pass `INT64_MAX`. Event, room and membership writes stop
`sync_stream_write_reserve` below that, so code that stores one and then allocates never reaches the throw with it
committed. Other writes followed by a position check `sync_stream_has_write_reserve` first, unless they revoke access
(ADR-0315).

## Joined-room timelines and holes in the event graph (ADR-0289)

A classic `/sync` joined room's `timeline` is the newest `timeline_cap` events after `since` that pass
the filters, read by `newest_timeline_window` from the newest row (ADR-0616). `limited` is true when that window was cut by
the cap, when the walk ran out of its budget of rows not taken or of bytes parsed (ADR-0977), **or** when an event in it has a hole
before it: any ID in its `prev_events` that is not *held*, i.e. has no `store.events` row or a row whose
status is `outlier` with no state group (rejected and soft-failed rows are held; an outlier that `/get_missing_events` or backfill placed has a state group and is held, ADR-0290). The window then starts at the newest such
event (kept: the hole lies before it) and `prev_batch` is that event's stream ordering, so `/messages`
(and its backfill) reaches what lies before. An outlier is never the event the check starts from. Select the room's events through
`store.events.room_in_stream_order(room_id)` (ADR-0435: the room's own rows, every status, already in stream order),
never a walk of `store.events` filtered by room. Look
only at the window's events and look prev events up with `EventTable::contains`/`find` (indexed); never
scan the store per event, this runs under `runtime.mutex`. A limited incremental response also carries
the state at the start of the timeline. Sliding sync has its own builder and `limited` rule and is not
affected.

## Sliding sync connection state

MSC4186 tracks per-connection state keyed by `conn_id`. On a no-`pos` poll, the server
uses `conn.last_event_ordering` as the since-baseline so repeated `timeout=0` polls return
a delta (empty rooms, same pos) rather than re-sending the full initial sync.

The connections are a `SlidingSyncConnectionTable` (map plus an index by `last_used`): change them only through `touch`, `retain`, `erase`, `erase_prefix` and `erase_idle`, so the idle sweep pops from the index front and never walks every user's connections (ADR-0663).

## Sliding sync timelines

A room's `timeline` is the newest `timeline_limit` events the user may see, after its delta
floor unless the room is initial or expanded. Whenever it holds fewer events than it could,
`build_room_response` sets `limited`. Every non-empty timeline gets `prev_batch`, the stream
ordering of its oldest event, because `/messages?dir=b` returns events strictly older than
`from`. Never truncate a timeline without both: a client takes an unflagged timeline for the
room's whole history (Element X's room list asks for `timeline_limit: 1`; 0.12.45).

When a request raises a seen room's effective `timeline_limit` past
`room_timeline_limits[room]` (`timeline_limit_expands`), the room is built with
`TimelineExpansion::expand`: the latest events are resent and `expanded_timeline` is set if any
predates the last send. `required_state` keeps its floor. The handler skips the long-poll for such
a request, but only once per request `pos` (`expansions_answered`, ADR-0221). A pos no stream
advanced is not acknowledged by a repeat, so skipping again would spin the client. Record the
effective limit of every room built, or the next request expands it again.

Which list rooms can expand is read from each list's previous window while its config is
unchanged (`list_configs`). A list that is new or changed is computed before the long-poll
decision, because its window can hold a sent room its previous window lacked. Lists are not
sticky (MSC4186), so a response keeps only its own request's lists in `list_configs` and
`list_prev_windows`; a list dropped and sent again is new. Do not compute
every list before that decision: ranking the room list walks the unread counts under
`runtime.mutex`, and an idle long-poll is woken by every unrelated stream bump.

## Sliding sync room access

A sliding sync request names rooms in `room_subscriptions` and in the room-scoped extensions'
(`receipts`, `typing`, `sticky_events`) MSC4508 `rooms` arrays. None of those names is proof of
entitlement: a user needs to join a room to view events in it (C-S API, "Room history visibility"). Classify every client-named room before
reading anything about it: `room_access_for()` for a single room, `room_access_index()` for a
request that names many:

- `joined`: serve in full.
- `invited`: stripped invite state only (`invite_state`), no timeline, no `required_state`.
- `none` (no membership, leave, ban, knock): omit silently from subscriptions and extensions. Lists hold knocked and
  departed rooms (below); a subscription never serves one.

`world_readable` is not permission to subscribe. The extensions drop rooms the caller has not
joined.

Lists hold invited rooms too (ADR-0864). `compute_room_list` ranks `joined_rooms()` and `invited_rooms()` together; an
invited room's sort keys and filters come from its invite (`by_recency` is the invite row's stream ordering,
`by_notification_count` is 0, name, type and encryption from the invite's stripped state), never from the room's
current state or events. The handler withholds the invites it may not show (`withhold_invite`, decided by
`sliding_invite_is_deliverable`) before any list is computed, and never passes a room the lookups call invited to
`build_room_response`: it is sent `invite_state` only, recorded as `invite:<room_id>` in `rooms_seen` at the invite
row's own stream ordering (never the visible position, which a commit in flight can leave below it). Whether the
connection was already sent an invite is `sliding_invite_already_sent`, which the response and the long-poll wake check
both call: the invite's row stays above the token while that commit is in flight, and a wake check of its own would
answer every poll with nothing in it.

Lists also hold knocked, kicked and banned rooms, and left rooms the connection was sent before (MSC4186 "Lists",
ADR-0867). Their sort keys come from the membership row (`recency`), their name key is empty, a departed room counts as
encrypted only if the encryption event predates the departure (`room_state_event_id` over the access from the user's own row, never a walk of the room's rows), and they are never passed to `build_room_response`: a
knock is sent its stripped state, a departure `build_departed_room_response` (state as of the departure, the user's own
membership events, never anything later, its timeline the newest `timeline_limit` of them; the state's types and
keys come from `state_entries_after`, and only an event it uses is parsed, because a room's state has no byte limit),
each once per membership
change under `membership:<room_id>`, recorded at the membership row's own stream ordering as an invite's is; the response
and the long-poll wake check both ask `sliding_membership_already_sent`. A knock's filters and name key read the stripped state it is sent: the invite record
when it has one, else, for a room this server holds, the room's current state (`stripped_summary_event`). `rooms_seen`
also holds `dm:<room_id>` for a joined room last sent as a DM (ADR-0865), and `name:<room_id>` / `avatar:<room_id>`, the
stream ordering of the `m.room.name` / `m.room.avatar` event the room was last sent with: a room whose event differs is
sent again, a removed one as `null` (ADR-0869). Any reader that treats its keys as room IDs strips `invite:`,
`membership:`, `dm:`, `name:` and `avatar:` (`sliding_previously_sent_rooms`).

`parse_sliding_sync_request` clamps `timeline_limit` to
`sliding_sync_max_timeline_limit`; `sliding_sync_request_limit_violation` caps subscriptions (100),
`required_state` pairs, lists (100), sort keys per list (3) and `bump_event_types` per list (64)
(the handler answers a violation 400 `M_INVALID_PARAM`). It also caps `room_types`/`not_room_types` (16 each), ranges (16) per list, a `conn_id` and list name (255 bytes) and the bytes of lists a request would make a connection keep (64 KiB; `sliding_sync_retained_bytes`); `sliding_sync_json` refuses a request that would take the device's connections past 256 KiB together, before creating its entry (ADR-0663). A new list field is added to `sliding_sync_retained_bytes`.

Everything a connection keeps, in both copies, is measured by `sliding_sync_state_bytes` (ADR-0975): add a new field of `SlidingSyncConnectionState` or `SlidingSyncPendingResponse` there, and to the list of fields in `tests/unit/test_sliding_sync_connection_limits.cpp`. The handler calls `SlidingSyncConnectionTable::retain` after it stores a response; that drops the longest unused connections over 128 MiB for a user or 1 GiB in total. Windows are kept as `SlidingSyncWindows` (each room ID once), never as strings for each list. A name from the client that is kept must have a checked form and length. The keys are made only by `SlidingSyncConnectionKey.hpp`; whatever ends a device's sessions calls `erase_prefix` (`end_sliding_sync_of_device`, `end_sliding_sync_of_user` in `AuthService.cpp`).

A room's sliding sync timeline is read through `newest_timeline_window`, like `/sync`'s, so it stops after `max_timeline_rows_skipped` rows not taken and then is `limited` with a `prev_batch` where the walk stopped (ADR-0664). Never add a loop over `room_in_stream_order` that `continue`s on a visibility test.

A list filter or sort key reads the request's `SlidingSyncRequestLookups`, never a scan of `store.memberships`, `store.state` or `store.receipts` per room (ADR-0665); a new filter adds a lookup there. Only `joined_rooms()` reads the room table (`room_rows_visited`), so the long-poll's invite check, which asks only `is_invited` and the filters, costs the user's own rows. A filter that needs to know whether the user is joined to a room (`space_children`) reads the join rows until `joined_rooms()` has run, never `m_joined` alone: the invite check never lists the joined rooms.

`compute_room_list` sorts while the runtime lock is held. Every sort key is computed once per
room before `std::stable_sort`, never inside the comparator, which runs O(N log N) times
(ADR-0172). Every new
extension that takes a client-named room list must gate on room access too.

When a request names many rooms, classify them through `room_access_index()`, built once per
request, not `room_access_for()` per room: each `room_access_for()` call scans every membership
row in the store, and this runs under the runtime lock. `build_extensions` builds one index for
receipts and typing; the sliding-sync handler in `ClientServerRuntime.cpp` builds one for
`room_subscriptions` and passes it to `build_extensions`, so a request scans the memberships once. The
room-scoped extensions' `rooms` arrays are de-duplicated by the parser and capped at
`room_subscriptions` (ADR-0174), and their `lists` arrays at `lists` (ADR-0861). A new client-named room list gets the
same cap. A new room-scoped extension takes MSC4508's `lists` and `rooms` and serves
`joined_extension_scope_rooms` over the handler's `ExtensionScopeSource`; never read its rooms another way.

## Sliding sync account data

The `account_data` extension (MSC4548, ADR-0865) serves the rooms of its MSC4508 scope (`extension_scope_rooms` over the
handler's `ExtensionScopeSource`), whatever the user's membership, not the rooms of the response. It sends a global row
when it changed after `since`, and all of them when the connection's `ExtensionScopeHistory` says the extension was off;
a room row when it changed after `since`, or every row of a room entering the scope (not in `account_data_rooms`), which
covers a room new to the connection (ADR-0493). With no history it falls back to `initial_room_ids`. A room is found in
the scope through a hash set, never a scan per row. Room account data outside the scope does not wake a long poll. The
floor a row is sent from is `account_data_floor_for` (`ExtensionScope.hpp`), which the long-poll check reads too, so
turning the extension on or a room entering its scope answers a poll at once with what predates `pos`, and such a
response sets `sent_on_scope_entry` and takes a `pos` page (ADR-0869). The extension only copies the rows
(`AccountDataEvent`); the handler makes their JSON after it has let `runtime.mutex` go (ADR-0932).

The receipts extension (MSC4551) sends a room entering its scope for the first time its initial receipts: the user's
own and every user's on the events of its timeline in this response (`ExtensionScopeSource::timeline_event_ids`), and
nothing older; a room whose entry is `initial` or `expanded_timeline` (`fresh_timeline_rooms`) also gets the receipts on
its timeline. First entry is `enters_receipts_scope` (the connection never held the room there: no receipt room, no floor), shared with the long-poll check, which wakes for the user's own
receipt in such a room (ADR-0869). Every extension ORs into `SlidingSyncExtensionResponses::sent_on_scope_entry`, never
assigns it. Typing and receipts keep their `{type, content}` wrapper (ADR-0868). Every extension answers under each
name its request used, bare or MSC-prefixed (`ExtensionNames`, `name_sliding_extensions`).

A room's timeline is built newest first and stops at `timeline_limit + 1` events (ADR-0494); a filter added to that walk is a
per-event test. Counts, heroes and required state read the room's own membership and state rows
(`for_each_room_membership_row`, `for_each_room_state_row`, `find_current_state_event_id`), never `store.memberships` or
`store.state` filtered by room.

## Receipt visibility

`/sync` and the sliding sync receipts extension decide what a viewer may see of a stored
receipt through `receipt_visible_to()` and nothing else: `m.read` is public, `m.read.private`
is visible only to the user who sent it, `m.fully_read` never appears in `m.receipt` (it is
the owner's room account data), and an unknown type is withheld. Do not index
`database.persistent_store.receipts` by type without going through it.

Receipts are durable rows (`database::store_receipt`, ADR-0169), keyed by
`(room, type, user, thread_id)`. Build `m.receipt` content with
`ReceiptContentBuilder`, which carries `thread_id`. `/sync` emits
`build_per_thread()`: one `m.receipt` event per categorisation (unthreaded, `main`, each
thread root), because one event's content holds a single receipt per user, type and event
and an unthreaded and a threaded `m.read` for one event are two receipts (Receipts, "one
event per room and thread"). `build()` merges them, keeping the latest, for sliding sync,
whose receipts extension carries one event per room.

## Left rooms in `/sync`

`rooms.leave` lists rooms the user left or was banned from (`membership` `leave` or `ban`).
`build_left_room` (`ClientServerRuntime.cpp`) builds each: the room's events after `since` up to the
event that ended the stay, selected by the request's timeline filter (`types`, `senders`,
`contains_url`; `limit` 0 means none, `EventTypeFilter::limit_given`) and by
`HistoryVisibility`, the newest `limit`, with `limited` and `prev_batch`. The user's own leave or
ban is shown whatever the visibility says, so a rejected invite under `joined` visibility still
reports it. Initial-sync `state` is the state at the start of the timeline, or as of the leave
when the timeline is empty; an incremental sync's `state` carries the leave only when the
timeline does not. An incremental sync lists a leave once, after `since`; `include_leave` lists
left rooms on an initial sync only. `sync_json` computes `room_read_access_for` per left room and
`build_left_room` obeys it (ADR-0357): `none` (a retracted knock, a declined invite, a ban before
any join) gets no room state, only the user's own leave or ban, in the timeline or, when the
timeline filter excludes it, in `state`; `as_of` never gets state later than the access boundary
(a user who left and was then banned). Never build a left room's state without that access. A forgotten room has no membership row and is never listed
(Leaving rooms: "forgotten ... will never appear in the response to `/sync`"). Do not add the
events after the leave to a left room's timeline.

## Viewer-dependent `unsigned`

A client's `unsigned` is never the stored one, filtered: `unsigned` is outside every signature, so a remote
sender can put anything in it (`m.relations`, `redacted_because`, `prev_content`, `age`, `transaction_id`,
`membership`). `client_event_with_id` and sliding sync's `client_event_json` drop it and build it from what the
server computes: `replaces_state`, `redacted_because` and the viewer's values below (ADR-0402). A new client-event
serializer does the same; a new `unsigned` field is added to what the server computes, never passed through.
Sliding sync applies `ViewerEventUnsigned` to its timelines too (`build_room_response` takes the request's `device_id`).

`unsigned.membership` and `unsigned.transaction_id` depend on who asks, so they are added per
request by `ViewerEventUnsigned`, never stored. `transaction_id` is given only to the device
that sent the event (`client_txn_ids.device_id`; a transaction ID is scoped to a device, and a
login that names an existing `device_id`, or a token refresh, is the same device). It reads the
record through `database::find_client_txn_by_event_id`, one hash lookup per event served; never
scan `client_txn_ids` per request, the table grows with every message the server stores and
nothing prunes it. `membership`
comes from `HistoryVisibility::membership_at`: the user's `m.room.member` state in the state group
after the event, `leave` before they had any. `/sync` timelines and `GET .../event/{eventId}`
use it; a new read path that returns timeline events to a client should too.

## Bundled aggregations (ADR-0430)

`unsigned.m.relations` is built by `BundledAggregations` and nothing else, at the point an event is serialized:
`/messages`, `/context`, `/event`, the `/relations` forms, `/search` (results and context), `/threads`, `/sync`
and sliding sync. `/sync` and sliding sync pass `enabled = limited` (spec: only a `limited` section); a new
read path that returns timeline events calls `make_bundled_aggregations` (`RoomService.hpp`) and `apply()`.
Children come from `EventTable::for_each_relation_child_newest_first`, never a scan of `store.events`, capped
by `max_aggregated_children_examined` (per relation kind, so one kind never exhausts another's window), `max_aggregated_edits_parsed` and `max_reference_chunk_entries`. A child
counts only if it is in the parent's room, not rejected or soft-failed, not from an ignored sender and
`HistoryVisibility::can_see`. A stored `unsigned.m.relations` is never passed through. State events get none, a
redacted original gets no `m.replace`, and `latest_event` is the greatest `(depth, stream_ordering)`
(`is_later_in_thread`, shared with `/threads`).

## Unread counts

Every unread count `/sync` and sliding sync report (`unread_notifications`, sliding
sync's counts, the `by_notification_count` sort) is computed from
`read_receipt_markers()` with `count_unread_by_thread()`;
`GET /notifications` `read` asks the same markers (`ReadMarkers::covers()`). The
push badge has a pass of its own (below). Spec: "the server is to partition the
notification count to each thread". An unthreaded receipt covers every earlier
event; a threaded one covers only its own thread (`main` or the root), found by
`event_thread_id()` through up to 3 relation hops.
Do not compare an event's stream ordering with a single receipt position: that
is the bug a threaded receipt used to cause. A non-state event the user sent also
reads its own thread (`read_markers_for`, ADR-0170); never let a state event do
so, or a profile change would mark every room read.

`read_markers_for()` finds each receipt's event with `find_in_room` and reads the user's own events through
`room_in_stream_order`; `count_unread_by_thread()` walks that room index too, both newest first and for at most
`max_unread_rows_examined` (1000) rows (ADR-0435, ADR-0617). `count_unread_by_thread()` is the one walk for these counts; `/sync` reports its
split when the filter sets `unread_thread_notifications`. What counts is the
user's push rules' decision (R15, ADR-0205): the walk asks a
`sync::UnreadEventClassifier` (`homeserver::PushRuleUnreadClassifier` in
production) about every unread event, and counts only events after
`counted_after()`, the start of the user's current join. Never decide notify or
highlight from the event type or `m.mentions` here. Only `accepted` events the
user may see count: the walk asks `unread.visible()` (`HistoryVisibility::can_see`,
the request's own filter for `/sync` and sliding sync) before it classifies,
because a backfilled event from before the join is ordered after it. `visible()` is also
false for a non-state event from a sender the user has ignored (Ignoring Users: the client
no longer receives it; state events still count). The classifier resolves the user's
`m.ignored_user_list` once, at construction (`trust_safety::resolve_ignored_users`), and
`visible()` searches an event's JSON only when its sender is ignored, and parses it only when it may be state; /sync, sliding sync and the push badge all get it through the classifier.

Build one classifier per request and pass it to every count in that request
(`/sync`, `compute_room_list`, `build_room_response`). It loads the user's rules
once, and on first use gathers every room's facts from one walk each of the
memberships and the current state (event lookups through the request's
`HistoryVisibility` index). A room's join start comes from the user's member events,
walked back through their recorded predecessors (ADR-0617). Never add a lookup to it
that walks a whole table per room (ADR-0207).

The push badge (`homeserver::count_push_badge`, the Push Gateway `counts.unread`)
does not use `count_unread_by_thread()`: it runs under `runtime.mutex` for every
recipient of every event, so it makes one walk of the events, newest first in
stream order (`in_stream_order()`, ADR-0215), stops once every room is settled,
visits at most 10000 rows and saturates at 1000 (ADR-0207). It applies the same
rules through shared helpers (`thread_read_by_own_event`, `event_thread_id`, the
classifier, its `counted_after()` included) and resolves receipt positions as
`read_markers_for()` does; tests hold it equal to the walk whenever it is not
capped. Change one, change both. Capped, it is a lower bound that never counts an
event `/sync` would not. Its setup walks each table a fixed number of times
(`PushBadgeCount::table_walks`), whatever the number of rooms. `/sync` and
sliding sync are exact up to `max_unread_rows_examined` rows and a lower bound past it (ADR-0617).

## History visibility and room read access

**Every client read path that returns room events or room state goes through these two, and
nothing else decides what a user may see** (ADR-0084; audit CSAZ-2, CSAZ-3).

- `HistoryVisibility{store, user}` (`HistoryVisibility.hpp`) answers "may this user see this
  event?" by the spec's five rules against the state recorded for the event (its ADR-0064 state
  group), with the two before-or-after special cases (`m.room.history_visibility` events and
  the user's own `m.room.member` events). Build **one per request** and reuse it across rooms
  and events: it caches per state group and builds its indexes over the store lazily, once.
  Call `can_see()` on every event a response would carry: timelines (`/sync`, sliding sync),
  `/messages`, `/context` (target and both lists), `/event`, `/search` and its per-result
  context, `/relations`, `/threads`, the `initialSync` chunk. A new endpoint that returns room
  events must call it.
- MSC4354 sticky events are the one exception to the rules (ADR-0858): an `accepted` event with an unexpired sticky
  row of its own room is visible to a user whose membership of that room is `join` now, whatever the visibility, until
  it expires (`is_sticky_for_joined_user`, checked after the withheld-redaction test). The sticky clock is read once
  per instance. Do not widen it to other statuses, to a user who has left, or to an expired row.
- Rule 3 (`shared`: the user joined "after the event was sent") compares the depth of the user's newest
  accepted join with the event's depth, never stream orderings (ADR-0308): an event fetched as history is
  stored after the join it precedes. Do not order by stream ordering anywhere the question is "before or after
  in the room". Depth is chosen by whoever creates an event (a federated join's by the resident), so for a user
  whose membership is `leave` or `ban` an event the depth rule allows is hidden if it descends from their leave
  (`may_descend_from_departure`, ADR-0311): a walk of held `prev_events` that stops at events stored before the
  leave and at events not held, and fails closed past 500 events or when the leave event is not held. Never
  replace it with a local depth: after a federated join the join's predecessors are not held (ADR-0311).
- It fails closed. A broken group chain, a group naming an event the store lacks, or a
  rejected or soft-failed event means not visible. Never substitute the room's current state.
  An event with no state group that is not an outlier (pre-ADR-0064 history, stored `accepted`) is judged by rule 2
  alone from the user's own membership timeline; an undeterminable timeline denies.
  An outlier with no state group was fetched as history (ADR-0069, ADR-0070): its place in the room is unknown and
  its stream ordering is the fetch time, so it is denied (ADR-0415) until a snapshot gives it a state group, when
  the ordinary check applies. Do not judge a group-less outlier by rule 2.
  The one exception is the user's own `m.room.member` event held as an outlier with no state group
  (a received invite, the leave that rejected it): it is visible to that user, who was sent it already
  (ADR-0304). Do not widen it to other events or other users.
- `room_read_access_for(store, room, user)` (`RoomReadAccess.hpp`) answers "what room state
  may this user read?": `current` (joined), `as_of` (was joined and left, was kicked or banned:
  the state recorded at the event that ended the join, `boundary_event_id`), or `none` (knock,
  invite, declined invite, never joined, forgotten). `room_state_entries()` returns the state
  for it, optionally at an `at` position, never later than the boundary. The state at a position is the state
  recorded for `state_anchor_event()`, the newest accepted event at or before it, and is readable only where that
  event is: a client-chosen `at` whose anchor `can_see` rejects is `403 M_FORBIDDEN` (ADR-0414, the lower bound
  ADR-0084 lacked). Judge the anchor, never the members one by one: a roster holds members who joined before the
  caller, and a lookup per member under `runtime.mutex` is the F-10 cost. It gates `initialSync`,
  `/members`, `/joined_members` (current only), `/state`, `/state/{type}/{key}` and the `state` of
  `/sync`'s `rooms.leave` (ADR-0357).
- A user with no read access may still peek events (not `/members` or `/state`) when the
  room's **current** visibility is `world_readable` (`room_is_world_readable`); each event is
  still judged on its own state.
- `/messages` moves its token past hidden events and examines at most
  `ClientApiLimits::max_messages_events_examined` events and `room_page_event_bytes` of their JSON per page (ADR-0977).

Tests that write events straight into a `PersistentStore` must record a state group for them
(`tests/support/RoomHistoryFixture.hpp`), or the filter hides them.

## Device lists

`changed` and `left` name *users*, not change events: a user appears at most
once across both lists however many rows the store holds for it in the range —
spec: client-server-api.md, "Extensions to /sync".

A sliding sync request with no `pos` is sent no `device_lists` at all (MSC4543 "Device lists", ADR-0865); the client
fills the gap with `/keys/changes`. An initial classic sync (`since` absent) deliberately
reports the full set rather than nothing, so a freshly logged-in device is
prompted to `/keys/query` its own user's devices straight away. The spec permits
either ("the server need only populate this property for an incremental
`/sync`"); this project chose to populate, and
`tests/integration/test_sync_handler_flow.cpp` pins that behaviour. Deduplication is what
keeps the initial response bounded.

All three surfaces that report device-list changes — `/sync`, the MSC4186 e2ee
extension, and `GET /_matrix/client/v3/keys/changes` — go through
`collect_device_list_delta` (`sync/DeviceListDelta.hpp`). It collapses the
store's append-only change log to one entry per subject user, so a subject is
never repeated however many rows the range covers, and resolves a subject that
both changed and left to whichever came last. Do not walk
`store.device_list_changes` directly.

Rows are written where a membership is applied to the roster, whichever path learned it:
`apply_membership_to_roster` (`RoomService.hpp`) records `changed` when a user joins and
`left` when they leave the last room they share with a local user, for local members of the
room and, when the user is local, for them. The membership acceptor (`send_join`,
`send_leave`) and `ingest_pdu_event` call it; a roster edit that skips it silently stops
`device_lists.left` for remote users. A user who joins over federation is also `changed` for
themselves (spec: a server may add a user to `changed` when they share a new room).

## `use_state_after` on `/sync` (ADR-0818 to ADR-0820, ADR-0827)

`state_after` is as of `sync_position`, not the last delivered event, or a state event the timeline filter hides is lost.
What a client is told is the room's **resolved** state as of a position, rebuilt from the current state and the store's
`state_change_log` (`ResolvedState.hpp`, ADR-0827); a delta (`joined_state_changes`) is `resolved_state_changes` between
`since` and the position, and a whole state (initial, `full_state`, a join in the window) is
`resolved_state_entries_at_position`. Never measure a delta from the state recorded for an event at `since`: on a forked
room that is one branch's, not what the client was told (the 1.1.1 defect). Never list the window's state events either (a
key state resolution moved back has none). `sync_json` calls `note_served(sync_position)` before it builds anything, so a
change recorded afterwards is filed above the position and the state told as of it never changes; a new path that serves
`state_after` does the same. A `since` the log does not cover (at or below the process's start, or below the room's
horizon) gets the whole resolved state, once. A window of messages costs no change and no state row; a test proves it with
`state_rows_examined` and the log's `rows_examined`. `select_sync_rooms` counts a logged change above `since` as news for a
`state_after` client. A sender's member as of the position in a joined room is `resolved_state_event_at` too.
A left room's delta is taken against `since` only when the user was joined then (`RoomReadAccess::join_ordering` at or
below `since`), and is the readable state minus the resolved state at `since`; a join in the window gets the whole readable
state (ADR-0820). A left room goes through
`build_left_room_state_after`, which reads only as far as `room_read_access_for` allows: never a joined room's delta, which
would tell a departed user what came after their leave. With lazy-loading the delta's member events are always kept
(`Plan::changed_event_ids`), and the senders' come by key from `member_event_at_position`. A timeline event is not state
in this mode, so a rule that relies on the timeline telling the client something applies to `state` only. Invited and knocked
rooms have no `state_after`; sliding sync does not read `use_state_after`.

## Lazy-loading room members on `/sync` (ADR-0450 to ADR-0454)

`room.state.lazy_load_members` (never `room.timeline`'s) turns it on. `state` then carries the non-member state the room would carry without lazy-loading (the state filter and the incremental
delta still apply) and only
these `m.room.member` events, each passed through the state filter first: the senders of delivered timeline events, as of
the timeline's start; on a limited incremental sync every member change in the gap (never redundant); the user's own on an
initial sync, `full_state=true` or a join in the window, unless the join is in the timeline. All of it is decided by
`LazyRoomSelector` (`ClientServerRuntime.cpp`) inside the state builders; a sync that builds no state calls
`build_lazy_sender_members`. Look a member up by key (`member_event_at_timeline_start`), never by scanning the room's state.

`LazyMemberTracker` skips a member only when the client has acknowledged that exact event: an entry is recorded
pending, a request whose `since` equals its token exactly settles it (any other `since` deletes a pending entry; "at or
past" is not proof, a retried long-poll can answer past a token the client never received), and only a settled entry
whose token the `since` covers is redundant. A room the user just (re)joined does not consult the tracker.
`begin_request` runs after the long-poll wait and deletes entries `since` does not cover; `record_sent` runs after the
body is built. Its mutex is a leaf below
`homeserver.mutex`; do not call out of it or take another lock inside it. Do not replace it with a "sent" set (ADR-0450 has
the lost-response sequence that breaks it). `/messages` and `/context` stay stateless (ADR-0451). A change to a rule above
changes the tracker's tests with it.

## Sticky events (ADR-0855)

`/sync` and sliding sync deliver MSC4354 sticky events through `sticky_candidates_of_room` and `select_sticky_for_sync`
only; never loop the sticky table or the room's events. The clock is `database::sticky_clock_now_ms`, the one the send
path records with (tests move it with `PersistentStore::test_sticky_clock_ms`), and everything is off when
`ClientApiLimits::sticky_events_enabled` is false. Both serializers (`client_event_with_id` and sliding sync's
`client_event_value`) add the remaining time with `database::attach_sticky_remaining`.

- **Classic `/sync`** (`classic_sticky_events`, `ClientServerRuntime.cpp`): `rooms.join.{roomId}.sticky` and
  `msc4354_sticky`, the same array, only when non-empty. Candidates are the room's unexpired rows at or below the
  response's position from unignored senders; an initial sync, `full_state` or a room joined after `since` gets all of
  them, otherwise those after `since`. An event in this response's `timeline.events` is left out, and the timeline
  filter is applied first; the `state` and `timeline` filters do not touch the section. No history-visibility check
  and no count cap: every chosen event is sent, since classic `/sync` has no cursor and one left out would never be
  sent; `server.sticky_events.max_per_room` bounds it (ADR-0857, ADR-0858). Joined rooms only. A room with only a
  sticky event is not suppressed as empty, and a sticky sender is a lazy-loaded sender: a sender with no delivered
  timeline event gets the member at the timeline's start when that state holds one, else the member as of the
  response (`sticky_sender_members_at_position`, ADR-0862), never one read at the sticky event. `StreamToken` has no sticky
  component: do not add one.
- **A redaction that has not been applied is never a candidate** (`sticky_candidates_of_room` asks
  `database::redaction_is_withheld`, ADR-0862): the sticky exemption skips history visibility, not withholding.
- **Both surfaces add an event only when its served form `carries_sticky_remaining`** (ADR-0858): the clock is read
  again at serialization, and an event that expired after it was chosen is left out (and not recorded as delivered).
- **Sliding sync** (`sticky_events` or `org.matrix.msc4354.sticky_events`; both names in one request are one request
  answered under both): the connection keeps `sticky_delivered`, per room, the IDs sent in the extension or carried by
  a timeline. A response sends each in-scope joined room's undelivered events, oldest first, at most `limit` (default
  and at most 100; below 1 is refused by `sliding_sync_request_limit_violation`). The set lives in the pending response
  like every other connection state, so a repeated `pos` is built from the committed set and answers the same events.
  A request without the extension starts the set afresh; an out-of-scope room keeps its set, less expired IDs. A
  backlog is sent over several responses; when no stream advanced, each carries a `pos` page so the next request
  acknowledges it (ADR-0862). A backlog (`sticky_backlog_exists`, over the previous window and subscriptions or the
  named rooms) answers a long poll
  at once, except for a request at the same `pos` as a response that already delivered sticky events
  (`sticky_answered`): a pos no stream advanced is not acknowledged by a repeat, and answering again would spin the
  client. Scope is MSC4508's, from `extension_scope_rooms` over the response's list windows and subscriptions, then
  joined rooms only (ADR-0858). The typing and receipts extensions use the same scope (ADR-0861).
- **Typing and receipts entering scope (ADR-0863):** the connection keeps what each response left in the typing and
  receipts scope (`extension_scope_history`, committed like the rest of the pending response). A room entering the
  typing scope is sent its current typing state, and a room back in the receipts scope the receipts after the position
  it dropped out at (its floor). The long-poll check reads the same `enters_typing_scope`, `receipt_floor_for` and
  `enters_receipts_scope` and skips ignored senders as the response does, and a response that sent such state takes a `pos` page like a sticky
  delivery, so the next request acknowledges it. Never wake a poll for scope entry with a test the response does not
  share: it would be answered with nothing, again.
- **Lazy members (MSC4480):** in a room built with `$LAZY` members, the senders of the sticky events sent are timeline
  senders: `add_sticky_sender_members` adds their member events to `required_state` once per connection
  (`lazy_members_sent`), and a room whose only change is those events is still sent.
- **`required_state` is a list of references** (`homeserver::StateEventRefs`), written after `runtime.mutex` is let go. It
  carries none of the viewer's `membership`, `prev_content` and `transaction_id`; `timeline` does (ADR-0936).

## Long-poll behaviour

`sync_notifier` holds requests until an event arrives or `timeout` expires. A waiter names its user
(`SyncWaitParams::user_id`), and `publish` may name the users it affected (ADR-0437): a scoped publish wakes
those users' waiters, a publish with no scope wakes everyone. Scope a publish only when the affected set is certain
(`sync_audience_of_room`: the room's joined and invited members, the sender, the user a membership event is about);
receipts, typing, presence, device lists, account data, to-device, joins, leaves and the rest stay broadcasts. Never
read membership after publishing to decide whom to wake. Every publish moves generations even when the positions
did not advance (callers publish the visible position read at publish time, which can equal an earlier publish's); a scope
that is present and empty moves positions only. `PublishedStreamOrdering` (the reservation an inbound PDU holds while it
commits) ends with a broadcast when the visible position then passes its ordering (events were held behind it) and with an
empty scope otherwise; the PDU's own scoped publish does the waking, so a new path that stores an event under one publishes
its own scoped wake after the event is applied. A long-poll for a user takes a cursor (`observe`) and waits on
it; it is rerun only when its user's generation or the broadcast generation moved, never for the positions moving. All
three transports run `long_poll_wait`: cursor, then the positions check, then the rerun, and after a wake the NEW cursor
before the rerun, so a publish between the two costs one extra rerun, never a lost one. Do not erase a user's entry when
its last waiter leaves: a publish between two slices must be seen. The audience reads the room's rows through
`for_each_room_membership_row` (ADR-0437).
- The sliding-sync relevance check (`has_relevant_event` and the receipt and typing predicates) tests rooms against one set of the caller's joined rooms built from `for_each_user_membership_row`; the receipt, typing and sticky predicates look only at the joined rooms of their extension's MSC4508 scope, over the windows the previous response held and the subscriptions, so a change outside it never answers a poll with nothing (ADR-0861). Apart from the extensions, the user's own receipt in any joined room wakes a connection with a list sorted `by_notification_count` (`own_receipt_moved_in_any`), since it can move a room into or out of that list's window (ADR-0861). Likewise the user's own `m.tag` or `m.direct` wakes a connection with a list filtered on `is_favourite`, `is_dm`, `tags` or `not_tags` (`own_list_filter_data_moved`), since it can move a room into a window the poll saved (ADR-0861). A change of `m.direct` also wakes any connection when it changes the `is_dm` of a joined room it has sent and could send again, read against the room's `dm:` entry (`sent_room_dm_status_moved`, ADR-0869). It walks at most `sliding_sync_relevance_scan_rows` events, and treats reaching that cap as relevant (answer, never park, so no wake-up is lost and the next poll's walk is short). Never call a per-event `user_is_joined`-style scan of `memberships` there (ADR-0609). The same pass over the user's own rows also answers the poll for a deliverable invite newer than `since` that a subscription or a list whose filters it passes could hold (`room_passes_list_filters`, the list's own test), and for any newer row that is not an invite (a join, leave, kick, ban, or the end of an invite, sent or not: each can move a list's count); an event in a room the user is neither joined nor invited to still parks it (ADR-0864). A response that reports an invite with no stream advanced carries a new page (ADR-0862), or the next request would replay it.
- A long-poll on the `sync_pool` path does not wait on a pool thread (ADR-0569): it parks in `ParkedPollRegistry`
  (owned by `SyncNotifier`) and is resumed on the pool by a publish for its user or by its deadline. Park with a cursor
  taken before the last rerun (`SyncNotifier::park` inserts, then compares the cursor), keep the registry mutex a leaf
  (publishers call `wake_users` / `wake_all` after releasing the notifier mutex), and never answer from the registry.
  A client that disconnects while parked is found when it resumes or at its deadline. When the registry refuses (full,
  stopping) or there is no dispatcher, the old in-thread wait runs: 1-second slices with a peer peek, from the cursor
  already held. The no-pool fallback and the sliding-sync re-wait loop wait for the full remaining timeout in a single call
- The sync thread pool (`sync_pool`) is separate from the main thread pool to prevent
  long-polling clients from starving federation and other short-lived requests

## Key spec sections

- [Syncing](../../docs/matrix-v1.19-spec/client-server-api.md#syncing)
- [Filtering](../../docs/matrix-v1.19-spec/client-server-api.md#filtering)
- [MSC4186 Simplified Sliding Sync](../../docs/matrix-v1.19-spec/client-server-api.md)

## Redactions are withheld until they apply (CSAZ-11)

`HistoryVisibility::can_see` returns false for an `m.room.redaction` event that has not been applied
(`database::redaction_is_withheld`): rooms/v3.md "Handling redactions" says a redaction is not sent to clients
until both it and its target have been received and it would be applied. Every read path that returns events
already goes through `can_see`, so a new one gets this for free; do not add a path that bypasses it. Events a
redaction has been applied to are stored in their redacted form, and the serializers add
`unsigned.redacted_because` with `database::attach_redacted_because` (a new client-facing event serializer must
call it, and `database::add_redaction_compat`).

## Receipts are read through the store's receipt indexes (ADR-0737)

Never loop `store.receipts` in a request: use `database::receipts_in_room` (ephemeral `m.receipt` events, the sliding
sync receipts extension and its wake check) or `database::receipts_of_user_in_room` (`read_markers_for`, the push badge
count). A threaded receipt (`thread_id` other than `main`) is accepted by the POST handler only for the thread root,
an event that belongs to that thread, or an event whose relation chain reaches the root within 3 hops
(`receipt_event_is_in_thread`, `event_relates_to`, ADR-0746), and `store_receipt` caps a user's threaded rows in
a room. A test proves cost with `receipt_rows_examined`, not time.

## Classic sync reads per-room rows through the room indexes (ADR-0654)

`sync_json` reads a room's state through `find_current_state_event_id` / `for_each_room_state_row`, its memberships
through `for_each_room_membership_row` and its receipts through `receipts_in_room`; never loop `store.state`,
`store.memberships` or `store.receipts` per room. Joined rooms that pass the room filter are counted in
`processed_rooms` before any per-room work and the loop stops at `max_sync_rooms`. Tests prove cost with
`state_rows_examined`, `membership_rows_examined` and `receipt_rows_examined`.

## Unread reads parse a bounded number of bytes (ADR-0655, ADR-0904)

`read_markers_for`, `count_unread_by_thread`, `event_thread_id`, the push badge and every call of the
`UnreadEventClassifier` charge an `EventReadBudget` before each parse and each text search of an event, whatever they
read it for: the event, a thread parent, the user's member events, the state behind `visible()`, the power levels (once
for a room). One room gets at most `max_unread_bytes_parsed` (512 KiB) for all its walks, and `max_unread_rows_examined`
(1000) rows for each; the rooms of a request share 512 KiB for each of them, up to 12 MiB, and 4 KiB are kept back for
each room. ADR-0904 has the measurement behind the numbers. Rules:

- One budget per request (`SlidingSyncRequestLookups` owns the one of a sliding sync request), one `PushBadgeBudget` per
  hold of `runtime.mutex` for the badges. Never build one per room, or per event of a hold that sends several.
- When a charge is refused, stop as capped and do not count the event you were reading. Never take an event whose thread
  is not known for one of the main timeline: the user may have read it in its thread.
- Never count an event at or below `ReadMarkers::incomplete_up_to`.
- Start each walk with `begin_room_walk(room_id)`: that is what adds the room's bytes. Reads outside a walk have 1 MiB.
- Ask `refused()` after each classifier call, before you use its answer: a refused `counted_after()` is not "never
  joined", and a refused `visible()` is not "hidden". Never cache either.
- Nothing a refused read left behind may change what a later `HistoryVisibility::can_see` answers.
- A sliding sync request counts a room once, through `SlidingSyncRequestLookups::unread_counts`, whatever the number of
  lists that sort by it.
- The form of `event_thread_id` without a budget is for one or two events of a request.

In `sync_json` the "nothing new" check for a room runs before its counts.

## Choosing the events of a timeline parses a bounded number of bytes (ADR-0977)

`TimelineEventSelector` decides whether a room event is for a user: the RoomEventFilter, the ignore list, then
`HistoryVisibility`. `/messages`, `/context` and `/initialSync` use it through `RoomPageWalk` (one per walk), `/sync`
directly. Rules:

- Never parse a stored event to decide this without a charge to the walk's `EventReadBudget` first, and never write the
  three checks out again for a new route.
- `Verdict::unread` is neither shown nor withheld: stop before the event, and make the token lead to it.
- A page deals with its first row whatever it costs, or paging stops there. `RoomPageWalk` does this.
- The timelines of one request share one budget (`SlidingSyncRequestLookups::timeline_reads` for sliding sync), apart
  from the one of the counts. Call `begin_room_walk(room_id)` for each room, and give the budget to
  `newest_timeline_window`, which ends the window before a row whose read was refused.
- A room whose window was cut is in the answer even when nothing is in the window: an incremental sync that left it out
  would never tell the client of the events, for the next one starts after them.

## Room reads that skip rows a reader may not see take an examination budget (ADR-0656)

`/context` (each side of the event) and `/initialSync` walk `room_in_stream_order` in place and count every row they look
at, visible or not, against `max_messages_events_examined`, as `/messages` does; when it ends a walk early the `start`
or `end` token is the last row examined. Never copy a room's events into a vector to step through them.

## Every list of a sync filter is capped (ADR-0657)

Each list (`types`, `not_types`, `senders`, `not_senders`, `rooms`, `not_rooms`, `event_fields`) holds at most
`max_filter_list_entries` (100). `filter_list_cap_problem` finds an over-cap list in an uploaded, inline or stored filter;
`GET /sync`, `/messages`, `/context` and the upload call it and answer 400 `M_INVALID_PARAM`. The lenient parsers do
not refuse, and a new endpoint that matches a filter's lists against rows with a plain scan calls it too. It also refuses
more than `max_inner_wildcard_patterns` (16) patterns with a `*` before their last character in one event filter;
`POST /search`, whose lists have no cap, asks `PreparedRoomEventFilter::inner_wildcard_patterns` for the same (ADR-0922).
Pass every `types` / `not_types` entry of a client through `normalised_type_pattern` where the filter is parsed: it bounds
what one match costs, and an entry that can match nothing must stay in its list, because an empty list matches everything.


## Which joined rooms a classic sync serves (ADR-0658)

`select_sync_rooms` finds the candidate rooms from the user's own `join` membership rows (never by walking every room on
the server), and an incremental sync drops a room that cannot have news (no event, typing change, account-data row or
receipt above `since`) before it is charged to `max_sync_rooms`. Past the cap the most recently active rooms are served and
a room with news beyond it is skipped, as it always was. A new source of room news must be added to the check, or a room
whose only news it is would be dropped.

The once-per-request reads of a sync (the device-list delta, the stored-filter summary, the presence events and the push-rule
classifier's room sources) use the observer, user and presence indexes and the user's and rooms' membership rows (ADR-0659);
never walk `device_list_changes`, `filters`, `presence_states`, `memberships` or `state` there.
