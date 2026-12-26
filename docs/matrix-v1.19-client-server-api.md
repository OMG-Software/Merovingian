# Matrix v1.19 Client-Server API Reference

> Generated file. Do not edit endpoint rows by hand; regenerate with `node scripts/generate-matrix-v119-spec-doc.mjs`.
>
> This lists every operation in the v1.19 OpenAPI document. It is a spec reference, not an implementation-status tracker: operations the server does not route are listed in `docs/todos/capability-gaps.md`.

## Source

- Official OpenAPI document: https://spec.matrix.org/v1.19/client-server-api/
- Human-readable reference: https://spec.matrix.org/v1.19/client-server-api/
- OpenAPI: 3.1.0
- Title: Matrix Client-Server API
- Version: v1.19
- Generated: 2026-07-23
- Source SHA-256: `c7fe4072c6810491e436ac8e6dc212c7d653b6ce53b59e4ac752b4664b6f0e68`

## Summary

- Paths: 136
- Operations: 166
- Tags: 30

| Tag | Operations |
| --- | ---: |
| Account management | 17 |
| Application service room directory management | 1 |
| Capabilities | 1 |
| Device management | 5 |
| End-to-end encryption | 20 |
| Event relationships | 3 |
| Media | 13 |
| Mutual Rooms | 1 |
| OpenID | 1 |
| Presence | 2 |
| Push notifications | 12 |
| Read Markers | 1 |
| Reporting content | 3 |
| Room creation | 1 |
| Room directory | 4 |
| Room discovery | 4 |
| Room membership | 11 |
| Room participation | 21 |
| Room upgrades | 1 |
| Search | 1 |
| Send-to-Device messaging | 1 |
| Server administration | 9 |
| Session management | 9 |
| Spaces | 1 |
| Third-party Lookup | 6 |
| Threads | 1 |
| untagged | 3 |
| User data | 11 |
| User directory | 1 |
| VOIP | 1 |

## Account management

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/_matrix/client/v1/register/m.login.registration_token/validity` | `registrationTokenValidity` | none | - | 200, 403, 429 |
| `GET` | `/_matrix/client/v3/account/3pid` | `getAccount3PIDs` | access token | - | 200 |
| `POST` | `/_matrix/client/v3/account/3pid` | `post3PIDs` | access token | required application/json | 200, 403 |
| `POST` | `/_matrix/client/v3/account/3pid/add` | `add3PID` | access token | required application/json | 200, 400, 401, 429 |
| `POST` | `/_matrix/client/v3/account/3pid/bind` | `bind3PID` | access token | required application/json | 200, 400, 429 |
| `POST` | `/_matrix/client/v3/account/3pid/delete` | `delete3pidFromAccount` | access token | required application/json | 200 |
| `POST` | `/_matrix/client/v3/account/3pid/email/requestToken` | `requestTokenTo3PIDEmail` | none | required application/json | 200, 400, 403 |
| `POST` | `/_matrix/client/v3/account/3pid/msisdn/requestToken` | `requestTokenTo3PIDMSISDN` | none | required application/json | 200, 400, 403 |
| `POST` | `/_matrix/client/v3/account/3pid/unbind` | `unbind3pidFromAccount` | access token | required application/json | 200 |
| `POST` | `/_matrix/client/v3/account/deactivate` | `deactivateAccount` | optional | required application/json | 200, 401, 429 |
| `POST` | `/_matrix/client/v3/account/password` | `changePassword` | optional | required application/json | 200, 401, 429 |
| `POST` | `/_matrix/client/v3/account/password/email/requestToken` | `requestTokenToResetPasswordEmail` | none | required application/json | 200, 400, 403 |
| `POST` | `/_matrix/client/v3/account/password/msisdn/requestToken` | `requestTokenToResetPasswordMSISDN` | none | required application/json | 200, 400, 403 |
| `POST` | `/_matrix/client/v3/register` | `register` | none | required application/json | 200, 400, 401, 403, 429 |
| `GET` | `/_matrix/client/v3/register/available` | `checkUsernameAvailability` | none | - | 200, 400, 429 |
| `POST` | `/_matrix/client/v3/register/email/requestToken` | `requestTokenToRegisterEmail` | none | required application/json | 200, 400, 403 |
| `POST` | `/_matrix/client/v3/register/msisdn/requestToken` | `requestTokenToRegisterMSISDN` | none | required application/json | 200, 400, 403 |

## Application service room directory management

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `PUT` | `/_matrix/client/v3/directory/list/appservice/{networkId}/{roomId}` | `updateAppserviceRoomDirectoryVisibility` | appservice token | required application/json | 200 |

## Capabilities

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/_matrix/client/v3/capabilities` | `getCapabilities` | access token | - | 200, 429 |

## Device management

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/_matrix/client/v3/delete_devices` | `deleteDevices` | access token | required application/json | 200, 401 |
| `GET` | `/_matrix/client/v3/devices` | `getDevices` | access token | - | 200 |
| `GET` | `/_matrix/client/v3/devices/{deviceId}` | `getDevice` | access token | - | 200, 404 |
| `PUT` | `/_matrix/client/v3/devices/{deviceId}` | `updateDevice` | access token | required application/json | 200, 201, 404 |
| `DELETE` | `/_matrix/client/v3/devices/{deviceId}` | `deleteDevice` | access token | required application/json | 200, 401 |

Single-device GET, PUT and password-UIA DELETE extract `deviceId` from the
request path before the query separator. Unrelated query text does not rename
the selected device or alter its deletion/session revocation. Authentication
and the password-UIA requirement remain unchanged.

## End-to-end encryption

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/_matrix/client/v3/keys/changes` | `getKeysChanges` | access token | - | 200 |
| `POST` | `/_matrix/client/v3/keys/claim` | `claimKeys` | access token | required application/json | 200 |
| `POST` | `/_matrix/client/v3/keys/device_signing/upload` | `uploadCrossSigningKeys` | access token | required application/json | 200, 400, 401 (UIA: `m.login.password`, or `m.oauth` for an OAuth session, ADR-0797), 403 |
| `POST` | `/_matrix/client/v3/keys/query` | `queryKeys` | access token | required application/json | 200 |
| `POST` | `/_matrix/client/v3/keys/signatures/upload` | `uploadCrossSigningSignatures` | access token | required application/json | 200 |
| `POST` | `/_matrix/client/v3/keys/upload` | `uploadKeys` | access token | required application/json | 200 |
| `GET` | `/_matrix/client/v3/room_keys/keys` | `getRoomKeys` | access token | - | 200, 404, 429 |
| `PUT` | `/_matrix/client/v3/room_keys/keys` | `putRoomKeys` | access token | required application/json | 200, 403, 404, 429 |
| `DELETE` | `/_matrix/client/v3/room_keys/keys` | `deleteRoomKeys` | access token | - | 200, 404, 429 |
| `GET` | `/_matrix/client/v3/room_keys/keys/{roomId}` | `getRoomKeysByRoomId` | access token | - | 200, 404, 429 |
| `PUT` | `/_matrix/client/v3/room_keys/keys/{roomId}` | `putRoomKeysByRoomId` | access token | required application/json | 200, 403, 404, 429 |
| `DELETE` | `/_matrix/client/v3/room_keys/keys/{roomId}` | `deleteRoomKeysByRoomId` | access token | - | 200, 404, 429 |
| `GET` | `/_matrix/client/v3/room_keys/keys/{roomId}/{sessionId}` | `getRoomKeyBySessionId` | access token | - | 200, 404, 429 |
| `PUT` | `/_matrix/client/v3/room_keys/keys/{roomId}/{sessionId}` | `putRoomKeyBySessionId` | access token | required application/json | 200, 403, 429 |
| `DELETE` | `/_matrix/client/v3/room_keys/keys/{roomId}/{sessionId}` | `deleteRoomKeyBySessionId` | access token | - | 200, 404, 429 |
| `GET` | `/_matrix/client/v3/room_keys/version` | `getRoomKeysVersionCurrent` | access token | - | 200, 404, 429 |
| `POST` | `/_matrix/client/v3/room_keys/version` | `postRoomKeysVersion` | access token | required application/json | 200, 429 |
| `GET` | `/_matrix/client/v3/room_keys/version/{version}` | `getRoomKeysVersion` | access token | - | 200, 404, 429 |
| `PUT` | `/_matrix/client/v3/room_keys/version/{version}` | `putRoomKeysVersion` | access token | required application/json | 200, 400, 404, 429 |
| `DELETE` | `/_matrix/client/v3/room_keys/version/{version}` | `deleteRoomKeysVersion` | access token | - | 200, 404, 429 |

Backup-version DELETE also selects `version` from the path before `?`.
Unrelated query text cannot turn a successful deletion into a no-op on the
intended version. SQLite regressions check deletion after reopening the store,
preservation of another version and repeated deletion; encryption and backed-up
session cascade are outside that regression's scope.

## Event relationships

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/_matrix/client/v1/rooms/{roomId}/relations/{eventId}` | `getRelatingEvents` | access token | - | 200, 404 |
| `GET` | `/_matrix/client/v1/rooms/{roomId}/relations/{eventId}/{relType}` | `getRelatingEventsWithRelType` | access token | - | 200, 404 |
| `GET` | `/_matrix/client/v1/rooms/{roomId}/relations/{eventId}/{relType}/{eventType}` | `getRelatingEventsWithRelTypeAndEventType` | access token | - | 200, 404 |

## Media

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/_matrix/client/v1/media/config` | `getConfigAuthed` | access token | - | 200, 429 |
| `GET` | `/_matrix/client/v1/media/download/{serverName}/{mediaId}` | `getContentAuthed` | access token | - | 200, 307, 308, 429, 502, 504 |
| `GET` | `/_matrix/client/v1/media/download/{serverName}/{mediaId}/{fileName}` | `getContentOverrideNameAuthed` | access token | - | 200, 307, 308, 429, 502, 504 |
| `GET` | `/_matrix/client/v1/media/preview_url` | `getUrlPreviewAuthed` | access token | - | 200, 429 |
| `GET` | `/_matrix/client/v1/media/thumbnail/{serverName}/{mediaId}` | `getContentThumbnailAuthed` | access token | - | 200, 307, 308, 400, 413, 429, 502, 504 |
| `POST` | `/_matrix/media/v1/create` | `createContent` | access token | - | 200, 403, 429 |
| `GET` | `/_matrix/media/v3/config` | `getConfig` | access token | - | 200, 429 |
| `GET` | `/_matrix/media/v3/download/{serverName}/{mediaId}` | `getContent` | none | - | 200, 307, 308, 429, 502, 504 |
| `GET` | `/_matrix/media/v3/download/{serverName}/{mediaId}/{fileName}` | `getContentOverrideName` | none | - | 200, 307, 308, 429, 502, 504 |
| `GET` | `/_matrix/media/v3/preview_url` | `getUrlPreview` | access token | - | 200, 429 |
| `GET` | `/_matrix/media/v3/thumbnail/{serverName}/{mediaId}` | `getContentThumbnail` | none | - | 200, 307, 308, 400, 413, 429, 502, 504 |
| `POST` | `/_matrix/media/v3/upload` | `uploadContent` | access token | required application/octet-stream | 200, 403, 413, 429 |
| `PUT` | `/_matrix/media/v3/upload/{serverName}/{mediaId}` | `uploadContentToMXC` | access token | required application/octet-stream | 200, 403, 404, 409, 413, 429 |

## Mutual Rooms

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/_matrix/client/v1/mutual_rooms` | `getMutualRooms` | access token | - | 200, 400, 429 |

`next_batch` is `<offset>.<keyed hash of caller, target and offset>`, verified with one hash and a constant-time
comparison (ADR-0631); any other `from` is `400 M_INVALID_PARAM`.

## OpenID

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/_matrix/client/v3/user/{userId}/openid/request_token` | `requestOpenIdToken` | access token | required application/json | 200, 429 |

## Presence

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/_matrix/client/v3/presence/{userId}/status` | `getPresence` | access token | - | 200, 403, 404 |
| `PUT` | `/_matrix/client/v3/presence/{userId}/status` | `setPresence` | access token | required application/json | 200, 429 |

`GET` answers the caller's own presence, or another user's when they share a joined room (otherwise 403 `M_FORBIDDEN`, also for a user who does not exist); a local user with no presence is `offline`, a remote one is 404. `GET /sync` takes `set_presence` (`online` when omitted, `unavailable`, `offline`; another value is 400 `M_INVALID_PARAM`) and carries `presence.events` for users sharing a joined room. A device that synced `online` in the last 5 minutes holds the account online against another syncing `unavailable` (ADR-0875). An account's presence changes at most once in 5 s: a later `/sync` change in the window is dropped and a `PUT` is 429 `M_LIMIT_EXCEEDED` with `retry_after_ms` (ADR-0876). The same 429 (error `too many accounts are changing presence`) and dropped `/sync` change also come, for an account that has not changed at all, when every account in the server's presence tracker has a window open; `retry_after_ms` is then the soonest window's end, and the server logs `presence.tracker.full`. A `/sync` long-poll whose only news is the caller's own presence keeps waiting (ADR-0873). `presence.enabled=false` makes `GET` 404, `PUT` a 200 that stores nothing, and `/sync` presence-free. See `docs/user-manual.md` "Presence".

## Push notifications

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/_matrix/client/v3/notifications` | `getNotifications` | access token | - | 200 |
| `GET` | `/_matrix/client/v3/pushers` | `getPushers` | access token | - | 200 |
| `POST` | `/_matrix/client/v3/pushers/set` | `postPusher` | access token | required application/json | 200, 400, 429 |
| `GET` | `/_matrix/client/v3/pushrules/` | `getPushRules` | access token | - | 200 |
| `GET` | `/_matrix/client/v3/pushrules/global/` | `getPushRulesGlobal` | access token | - | 200 |
| `GET` | `/_matrix/client/v3/pushrules/global/{kind}/{ruleId}` | `getPushRule` | access token | - | 200, 404 |
| `PUT` | `/_matrix/client/v3/pushrules/global/{kind}/{ruleId}` | `setPushRule` | access token | required application/json | 200, 400, 404, 429 |
| `DELETE` | `/_matrix/client/v3/pushrules/global/{kind}/{ruleId}` | `deletePushRule` | access token | - | 200, 404 |
| `GET` | `/_matrix/client/v3/pushrules/global/{kind}/{ruleId}/actions` | `getPushRuleActions` | access token | - | 200, 404 |
| `PUT` | `/_matrix/client/v3/pushrules/global/{kind}/{ruleId}/actions` | `setPushRuleActions` | access token | required application/json | 200, 404 |
| `GET` | `/_matrix/client/v3/pushrules/global/{kind}/{ruleId}/enabled` | `isPushRuleEnabled` | access token | - | 200, 404 |
| `PUT` | `/_matrix/client/v3/pushrules/global/{kind}/{ruleId}/enabled` | `setPushRuleEnabled` | access token | required application/json | 200, 404 |

## Read Markers

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/_matrix/client/v3/rooms/{roomId}/read_markers` | `setReadMarker` | access token | required application/json | 200, 400, 429 |

## Reporting content

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/_matrix/client/v3/rooms/{roomId}/report` | `reportRoom` | access token | required application/json | 200, 404, 429 |
| `POST` | `/_matrix/client/v3/rooms/{roomId}/report/{eventId}` | `reportEvent` | access token | required application/json | 200, 404 |
| `POST` | `/_matrix/client/v3/users/{userId}/report` | `reportUser` | access token | required application/json | 200, 404, 429 |

## Room creation

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/_matrix/client/v3/createRoom` | `createRoom` | access token | required application/json | 200, 400, 403 |

## Room directory

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/_matrix/client/v3/directory/room/{roomAlias}` | `getRoomIdByAlias` | none | - | 200, 400, 404 |
| `PUT` | `/_matrix/client/v3/directory/room/{roomAlias}` | `setRoomAlias` | access token | required application/json | 200, 400, 403, 404, 409 |
| `DELETE` | `/_matrix/client/v3/directory/room/{roomAlias}` | `deleteRoomAlias` | access token | - | 200, 400, 403, 404 |
| `GET` | `/_matrix/client/v3/rooms/{roomId}/aliases` | `getLocalAliases` | access token | - | 200, 400, 403, 429 |

## Room discovery

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/_matrix/client/v3/directory/list/room/{roomId}` | `getRoomVisibilityOnDirectory` | none | - | 200, 404 |
| `PUT` | `/_matrix/client/v3/directory/list/room/{roomId}` | `setRoomVisibilityOnDirectory` | access token | required application/json | 200, 400, 403, 404 |
| `GET` | `/_matrix/client/v3/publicRooms` | `getPublicRooms` | none | - | 200 |
| `POST` | `/_matrix/client/v3/publicRooms` | `queryPublicRooms` | access token | required application/json | 200 |

Implementation note (0.12.16, CSAZ-5): local public-room listings now require
explicit directory publication; a public join rule alone does not publish a
room. `createRoom` defaults to private directory visibility, and explicit
public visibility publishes it. The existing public-join listing filter is
retained. Directory publication is still in-memory, and POST authentication
has not yet been enforced; both remain tracked gaps, not completed fixes.

## Room membership

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/_matrix/client/v3/join/{roomIdOrAlias}` | `joinRoom` | access token | required application/json | 200, 403, 429 |
| `GET` | `/_matrix/client/v3/joined_rooms` | `getJoinedRooms` | access token | - | 200 |
| `POST` | `/_matrix/client/v3/knock/{roomIdOrAlias}` | `knockRoom` | access token | required application/json | 200, 403, 404, 429 |
| `POST` | `/_matrix/client/v3/rooms/{roomId}/ban` | `ban` | access token | required application/json | 200, 403 |
| `POST` | `/_matrix/client/v3/rooms/{roomId}/forget` | `forgetRoom` | access token | - | 200, 400, 429 |
| `POST` | `/_matrix/client/v3/rooms/{roomId}/invite` | `inviteBy3PID` | access token | required application/json | 200, 403, 429 |
| `POST` | `/_matrix/client/v3/rooms/{roomId}/invite` | `inviteUser` | access token | required application/json | 200, 400, 403, 429 |
| `POST` | `/_matrix/client/v3/rooms/{roomId}/join` | `joinRoomById` | access token | required application/json | 200, 403, 429 |
| `POST` | `/_matrix/client/v3/rooms/{roomId}/kick` | `kick` | access token | required application/json | 200, 403 |
| `POST` | `/_matrix/client/v3/rooms/{roomId}/leave` | `leaveRoom` | access token | required application/json | 200, 429 |
| `POST` | `/_matrix/client/v3/rooms/{roomId}/unban` | `unban` | access token | required application/json | 200, 403 |

Implementation note (0.12.16, CSAZ-7): invite and knock summaries expose only
`sender`, `type`, `state_key`, and `content`. The disclosure policy permits the
seven room-summary types recommended in the stripped-state specification plus
the recipient's own membership, excluding other membership events, ACLs, power
levels, and custom private state. Local invitations retain their invitation-time
snapshot; historical and federated snapshots are re-pruned on client reads,
including sliding-sync invite responses. Matrix permits additional event types;
the restrictive allowlist is our policy (ADR-0088), not a protocol prohibition.

Implementation note (0.12.59): `POST /knock/{roomIdOrAlias}` on a room this server is not in goes over
federation (`make_knock`, `send_knock`) to the servers named by `via` or the pre-v1.12 `server_name`, routed as
a join is (ADR-0242, ADR-0243), with the body's `reason` on the knock event. A resident's 403 is a 403. The
resident's `knock_room_state` is kept, without entries whose signature does not check out, and shown as
`knock_state`. A room alias is not resolved by `/knock` yet: it answers 404.

Implementation note (Complement run 10): `POST /rooms/{roomId}/kick` answers `403 M_FORBIDDEN` when the target is not currently in
the room (spec, kick 403: "The kickee is not currently in the room."). "In the room" is a membership of `join`, `invite`
or `knock`, the states a `leave` event can end; a user who left, was banned or never had a membership is refused (a
ban is lifted with `/unban`).

Implementation note (Complement run 10):

- `GET /rooms/{roomId}/event/{eventId}` answers `404 M_NOT_FOUND` to a user with no read access to the room, the same
  answer as for an event that does not exist (the endpoint's only error is 404). `/context` still answers 403.
- `PUT /rooms/{roomId}/state/m.room.canonical_alias` validates the aliases the new content adds (those not already in the
  room's current event): `400 M_INVALID_PARAM` for invalid syntax or a wrong field type, `400 M_BAD_ALIAS` for an alias on
  this server that is not in the directory or points at another room. An alias on another server is checked for syntax
  only (the SHOULD would need a federation call); aliases already listed or being removed are not validated. The check
  runs only for a sender who may send the event, so anyone else gets the 403. The same check (and the `m.room.encryption`
  algorithm check, `400 M_BAD_JSON`) runs on `POST /rooms/{roomId}/send` with a `state_key` of `""` and, for
  `m.room.canonical_alias` entries of `createRoom` `initial_state`, before the room is stored: an alias the same request
  creates with `room_alias_name` is accepted, any other refused alias is `400 M_INVALID_ROOM_STATE`. A message event of the
  type (no `state_key`) is not judged. `createRoom` leaves `m.room.encryption` to the encryption policy (ADR-0445, ADR-0588).
- Invite permission (SS7, ADR-0552): a local user whose global account data `m.invite_permission_config` has `default_action` equal to the string `block` is refused every invite with `403 M_INVITE_BLOCKED`, nothing stored, on `POST /rooms/{roomId}/invite`, `PUT /rooms/{roomId}/state/m.room.member/{stateKey}` with membership `invite` (local invitee only), the federation `PUT /v1/invite` and `/v2/invite` (decided on main before anything is signed) and `POST /createRoom` (a local invitee who blocks refuses the whole request, creating nothing). A remote invitee's server that answers `M_INVITE_BLOCKED` makes `POST /invite` answer `403 M_INVITE_BLOCKED` (nothing stored or queued); in `createRoom` it drops only that invite and the room is kept (200). An invite already stored is withheld from `/sync` and sliding sync while the block lasts, and served again once it is lifted. A missing, invalid or other value blocks nothing.
- `createRoom` `invite_3pid` sends a third-party invite per entry through the trusted identity server (`m.room.third_party_invite`), after the room and the remote `invite` offers and under the same slot and deadline. A malformed entry or an identity server outside `trusted_servers` refuses the request (400 `M_BAD_JSON`, `M_INVALID_PARAM`, `M_SERVER_NOT_TRUSTED`) before the room exists; an identity server that fails afterwards leaves the room and is logged (ADR-0474). The entries count towards `max_create_room_invites`.
- `PUT /directory/room/{roomAlias}` and `POST /createRoom` with `room_alias_name` refuse a new alias with `400 M_TOO_LARGE` past `max_room_aliases_per_user` (aliases the user created; a request authenticated as an application service is exempt) or, for `PUT`, `max_room_aliases_per_room` (the spec sets no limit; ADR-0581). An alias that already exists keeps its `200` or `409 M_ROOM_IN_USE`. `GET /rooms/{roomId}/aliases` reads the room's aliases through an index and lists them sorted.
- `POST /rooms/{roomId}/upgrade` keeps `m.federate: false` in the replacement room's create event (ADR-0627), and moves the old room's local aliases to the replacement room and raises the old room's `events_default` and `invite` to the greater of 50 and `users_default + 1` when the upgrader may change its power levels (ADR-0476).
- `GET /rooms/{roomId}/relations/...` and `/threads` serve a user who has left (events they could see) and a peek of a `world_readable` room, through `HistoryVisibility`. `recurse=true` walks 3 levels and examines at most 2048 events beyond the first, below the oldest `max_messages_events_examined` direct relations (ADR-0990); `recursion_depth` is the levels completed (ADR-0475).
- `createRoom` refuses more than `server.client_api.max_create_room_invites` `invite` and `invite_3pid` entries (together) or `max_create_room_initial_state` `initial_state` entries (100 each by default) with `400 M_TOO_LARGE`, storing nothing, and invites a user listed twice once (ADR-0316).
- `PUT /user/{userId}/rooms/{roomId}/tags/{tag}` refuses a tag name over 255 bytes (the spec's limit) with `400 M_INVALID_PARAM`, and a value over 1 KiB or a new tag beyond 100 on the room with `400 M_TOO_LARGE`; any account-data row over 256 KiB is `400 M_TOO_LARGE` (ADR-0339).
- `PUT /sendToDevice/{eventType}/{txnId}` refuses a message over `server.client_api.max_to_device_message_bytes` (64 KiB) or a request addressing more than 1,000 local devices, or more than 256 remote servers that share no room with the user (ADR-0924), with `413 M_TOO_LARGE`, queueing nothing (ADR-0335, ADR-0336). A recipient's oldest queued rows are evicted past `max_to_device_bytes_per_user_device`.
- A client transaction ID is scoped to the device that used it, on `PUT /send`, `PUT /redact` and `PUT /sendToDevice`: a second device of the same account that reuses an ID makes a new request, a token refresh on the same device is a retransmission (ADR-0380). A request with no device (an appservice token naming none) has a scope of its own. The `eventType` and `txnId` are at most 255 bytes each (`400 M_INVALID_PARAM`), and the server forgets a to-device transaction after 7 days, so a retransmission after that is delivered again (ADR-0381).
- `DELETE /room_keys/version/{version}` deletes the version's keys with it, in one transaction, and a backup version number is never issued twice to a user (ADR-0384).
- `POST /keys/upload` refuses a one-time or fallback key that is not a string of 1 to 256 bytes or a key object (`key`, `signatures`, `fallback`) of at most 4 KiB with `400 M_BAD_JSON`; `device_keys`, each cross-signing key and each signed key of `/keys/signatures/upload` over 16 KiB are `400 M_TOO_LARGE` (ADR-0338).
- `POST /keys/claim` relays a remote server's answer only for the users and devices asked of it; an unusable answer is that server's entry in `failures` (ADR-0337).
- `GET /sync` serves a `since` token ahead of any of the server's streams as an initial sync, the same as a token it cannot decode, and hands back a token from its own streams (ADR-0315).
- `createRoom` `topic` writes `m.room.topic` with both `topic` and `m.topic` = `{"m.text":[{"body":..,"mimetype":"text/plain"}]}`,
  after `initial_state`, so it overwrites a topic given there. A `room_version` that is not a JSON string is
  `400 M_BAD_JSON`.
- Key backup uploads (`PUT /room_keys/keys[/{roomId}[/{sessionId}]]`) keep the better key for a session the backup
  already holds: a verified key beats an unverified one, then the lower `first_message_index`, then the lower
  `forwarded_count`. Keys equal on all three are not ordered by the spec; the one just uploaded replaces. The response
  is 200 either way.

Implementation note (run 10, 0.12.63): `invite_room_state` (an invite sent to another server) and
`knock_room_state` (a `send_knock` answer from this server) hold the room's stored signed PDUs of the
stripped-state types, create event first, as spec v1.16 requires; the client's `invite_state` and
`knock_state` are still stripped events. An inbound room version 12+ invite whose `invite_room_state` has no
create event, an unsigned or stripped entry, or an entry of another room is refused with 400
`M_INVALID_PARAM`; versions 1 to 11 are accepted as sent. `POST /rooms/{roomId}/leave` on an invite from
another server is a `make_leave` / `send_leave` to the inviter's server (the invite is ended locally when that
server no longer has the room, cannot be reached or fails, ADR-0965), and `POST /join/{roomId}` with no server named
tries the inviter's server.

## Room participation

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/_matrix/client/v1/rooms/{roomId}/timestamp_to_event` | `getEventByTimestamp` | access token | - | 200, 404, 429 |
| `GET` | `/_matrix/client/v3/events` | `getEvents` | access token | - | 200, 400 |
| `GET` | `/_matrix/client/v3/events` | `peekEvents` | access token | - | 200, 400 |
| `GET` | `/_matrix/client/v3/events/{eventId}` | `getOneEvent` | access token | - | 200, 404 |
| `GET` | `/_matrix/client/v3/initialSync` | `initialSync` | access token | - | 200, 404 |
| `GET` | `/_matrix/client/v3/rooms/{roomId}/context/{eventId}` | `getEventContext` | access token | - | 200 |
| `GET` | `/_matrix/client/v3/rooms/{roomId}/event/{eventId}` | `getOneRoomEvent` | access token | - | 200, 404 |
| `GET` | `/_matrix/client/v3/rooms/{roomId}/initialSync` | `roomInitialSync` | access token | - | 200, 403 |
| `GET` | `/_matrix/client/v3/rooms/{roomId}/joined_members` | `getJoinedMembersByRoom` | access token | - | 200, 403 |
| `GET` | `/_matrix/client/v3/rooms/{roomId}/members` | `getMembersByRoom` | access token | - | 200, 403 |
| `GET` | `/_matrix/client/v3/rooms/{roomId}/messages` | `getRoomEvents` | access token | - | 200, 403 |
| `POST` | `/_matrix/client/v3/rooms/{roomId}/receipt/{receiptType}/{eventId}` | `postReceipt` | access token | required application/json | 200, 400, 429 |
| `PUT` | `/_matrix/client/v3/rooms/{roomId}/redact/{eventId}/{txnId}` | `redactEvent` | access token | required application/json | 200, 400, 403, 404 |
| `PUT` | `/_matrix/client/v3/rooms/{roomId}/send/{eventType}/{txnId}` | `sendMessage` | access token | required application/json | 200, 400 |
| `GET` | `/_matrix/client/v3/rooms/{roomId}/state` | `getRoomState` | access token | - | 200, 403 |
| `GET` | `/_matrix/client/v3/rooms/{roomId}/state/{eventType}/{stateKey}` | `getRoomStateWithKey` | access token | - | 200, 403, 404 |
| `PUT` | `/_matrix/client/v3/rooms/{roomId}/state/{eventType}/{stateKey}` | `setRoomStateWithKey` | access token | required application/json | 200, 400, 403 |
| `PUT` | `/_matrix/client/v3/rooms/{roomId}/typing/{userId}` | `setTyping` | access token | required application/json | 200, 429 |
| `GET` | `/_matrix/client/v3/sync` | `sync` | access token | - | 200 |
| `POST` | `/_matrix/client/v3/user/{userId}/filter` | `defineFilter` | access token | required application/json | 200 |
| `GET` | `/_matrix/client/v3/user/{userId}/filter/{filterId}` | `getFilter` | access token | - | 200, 404 |

## Room upgrades

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/_matrix/client/v3/rooms/{roomId}/upgrade` | `upgradeRoom` | access token | required application/json | 200, 400, 403 |

## Search

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/_matrix/client/v3/search` | `search` | access token | required application/json | 200, 400, 429 |

A `search_term` over 1024 bytes is refused `400 M_TOO_LARGE` (the spec sets no limit; ADR-0330), as is a
`generic_search_term` on `POST /publicRooms` and a `search_term` on `POST /user_directory/search`. A result carries
`context` only when the request has `event_context` (the spec: "if requested"; ADR-0333). `keys` and the filter's
lists have no server maximum (ADR-0332), except that `types` and `not_types` of an event filter on any endpoint hold at
most 16 patterns with a `*` before the last character between them (`400 M_INVALID_PARAM`, ADR-0922). The contexts of
one answer share a budget: in a room of large events a later result has less context, and its `start` and `end` say where
to go on.

## Send-to-Device messaging

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `PUT` | `/_matrix/client/v3/sendToDevice/{eventType}/{txnId}` | `sendToDevice` | access token | required application/json | 200 |

## Server administration

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/_matrix/client/v1/admin/lock/{userId}` | `getAdminLockUser` | access token | - | 200, 400, 403, 404 |
| `PUT` | `/_matrix/client/v1/admin/lock/{userId}` | `setAdminLockUser` | access token | required application/json | 200, 400, 403, 404 |
| `GET` | `/_matrix/client/v1/admin/suspend/{userId}` | `getAdminSuspendUser` | access token | - | 200, 400, 403, 404 |
| `PUT` | `/_matrix/client/v1/admin/suspend/{userId}` | `setAdminSuspendUser` | access token | required application/json | 200, 400, 403, 404 |
| `GET` | `/_matrix/client/v3/admin/whois/{userId}` | `getWhoIs` | access token | - | 200, 400, 403, 404 |
| `GET` | `/_matrix/client/versions` | `getVersions` | optional | - | 200 |
| `GET` | `/.well-known/matrix/client` | `getWellknown` | none | - | 200, 404 |
| `GET` | `/.well-known/matrix/policy_server` | `getWellknownPolicy` | none | - | 200, 404 |
| `GET` | `/.well-known/matrix/support` | `getWellknownSupport` | none | - | 200, 404 |

The five `admin` routes stay on the client listener, but they need the administrator's access token to have stepped up
with a TOTP code on the admin listener (`POST /_merovingian/admin/mfa`, 15 minutes; [ADR-0887](adr/0887-administrator-authority-needs-a-totp-step-up-and-the-operator-routes-a-private-listener.md)). Without the step-up the answer is
`403 M_FORBIDDEN`. `m.account_moderation` appears in `GET /capabilities` only while the caller's token is stepped up.
`GET /_matrix/client/versions` and the three `/.well-known/matrix/` routes keep the authentication the table shows
and need no step-up.

## Session management

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/_matrix/client/v1/auth_metadata` | `getAuthMetadata` | none | - | 200, 404 |

Implemented: returns the OAuth 2.0 server metadata while `server.oauth.enabled` is true, and `404 M_UNRECOGNIZED` while it is off. The MSC2965 path `/_matrix/client/unstable/org.matrix.msc2965/auth_metadata` answers the same. Its registration endpoint, `POST /_merovingian/oauth2/register` (spec "Client registration"), is served: unauthenticated, `201` with the client ID and the registered metadata, RFC 7591 errors (ADR-0779 to ADR-0781). Its authorization endpoint, `GET` and `POST /_merovingian/oauth2/authorize` (spec "Authorisation code grant"), is served: the sign-in, account creation and consent pages, then a redirect with `code` and `state`, or an RFC 6749 error, in the query or the fragment (ADR-0787 to ADR-0789). Its token endpoint, `POST /_merovingian/oauth2/token` (spec "Token endpoint"), serves the `authorization_code` grant (PKCE `S256`, the redirect URI byte for byte, one transaction, a replayed code ending the session it produced) and the `refresh_token` grant (rotation as `/refresh`), for public clients only (ADR-0791 to ADR-0793). Its revocation endpoint, `POST /_merovingian/oauth2/revoke` (spec "Token revocation"), ends the session of an access or refresh token as `/logout` does and answers 200 whether or not the token was known (ADR-0795). A session from the token endpoint is refused at `POST /refresh` and at every endpoint that uses User-Interactive Authentication with `403 M_FORBIDDEN` naming the account page (ADR-0793, ADR-0794), except a change of held keys at `POST /keys/device_signing/upload`, which is the `m.oauth` stage (spec "OAuth authentication"): a 401 whose only flow is `m.oauth` with `params.m.oauth.url` the account page with `?action=org.matrix.cross_signing_reset`, completed by an `auth` holding just the `session` once the user has approved the reset there (ADR-0797). The account management URL (spec "Account management"), `GET` and `POST /_merovingian/account`, is served and advertised as `account_management_uri` with all six `org.matrix.*` actions; it reads `action` and `device_id` (ADR-0796, ADR-0798). With `server.oauth.device_grant_enabled=true` the device authorization grant (spec "Device authorisation grant", RFC 8628) is served and advertised: `POST /_merovingian/oauth2/device` as `device_authorization_endpoint`, the code page `/_merovingian/oauth2/link`, and the `urn:ietf:params:oauth:grant-type:device_code` grant at the token endpoint, answering `authorization_pending`, `slow_down`, `access_denied` and `expired_token` (ADR-0804 to ADR-0806); with it off the routes are `404 M_UNRECOGNIZED` and the grant `unsupported_grant_type`.
| `POST` | `/_matrix/client/v1/login/get_token` | `generateLoginToken` | access token | required application/json | 200, 400, 401, 429 |
| `GET` | `/_matrix/client/v3/account/whoami` | `getTokenOwner` | access token | - | 200, 401, 403, 429 |
| `GET` | `/_matrix/client/v3/login` | `getLoginFlows` | none | - | 200, 404, 429 |
| `POST` | `/_matrix/client/v3/login` | `login` | none | required application/json | 200, 400, 403, 429 |
| `GET` | `/_matrix/client/v3/login/sso/redirect` | `redirectToSSO` | none | - | 302 |
| `GET` | `/_matrix/client/v3/login/sso/redirect/{idpId}` | `redirectToIdP` | none | - | 302, 404 |
| `POST` | `/_matrix/client/v3/logout` | `logout` | access token | - | 200 |
| `POST` | `/_matrix/client/v3/logout/all` | `logout_all` | access token | - | 200 |

Refresh-enabled `POST /_matrix/client/v3/login` and `POST /_matrix/client/v3/refresh`
include `expires_in_ms` for positive configured access-token lifetimes. When
`security.access_token_lifetime_ms` is zero, both omit the optional field: its
absence means that the issued access token does not expire (Matrix v1.19).
Legacy login without refresh support is unchanged. These response semantics are
covered by `tests/conformance/test_token_expiry_conformance.cpp`; registration
expiry responses are outside that scenario's scope.

## Spaces

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/_matrix/client/v1/rooms/{roomId}/hierarchy` | `getSpaceHierarchy` | access token | - | 200, 400, 403, 429 |

`getSpaceHierarchy` walks the space depth-first. A child room this server holds state for is judged from that state for the
requesting user: joined or invited, `public`, `knock` / `knock_restricted`, `world_readable`, or `restricted` with the user joined
to one of the rooms the join rule names. A child it holds no state for is asked for over federation
(`GET /_matrix/federation/v1/hierarchy/{roomId}`) from the servers in the link's `via` (at most 3 per room, 16 requests per
walk, one outbound-budget slot and one deadline per request, `429 M_LIMIT_EXCEEDED` when the budget is full) and kept only if
the requesting user may see it according to what that server reported; local state, where the server has it, is always used
instead of the remote answer. With `suggested_only=true` the walk and every space's `children_state` carry the suggested links only.

`getRoomSummary` (Complement run 10) answers from local state for a room, or a local alias, this server holds state for, whatever `via` says. A room it holds no state of is asked for over federation (`GET /_matrix/federation/v1/hierarchy/{roomId}`, the `room` chunk: v1.19 defines no federation summary route) from at most 3 of the `via` servers (this server never asks itself; one outbound-budget slot and one deadline, `429 M_LIMIT_EXCEEDED` at once without a slot, with or without a token) and shown only if that server's own `join_rule`, `world_readable` and `allowed_room_ids` let the caller see it; otherwise, as for a room that does not exist, it is `404` to an authenticated caller and `401 M_MISSING_TOKEN` to one without a token. Any of the first 8 `via` values that is not a server name is `400 M_INVALID_PARAM`. An alias on another server is not resolved (ADR-0556). An authenticated caller is shown a room they are joined to, invited to or have knocked on, or that is `public`,
`knock` / `knock_restricted`, `world_readable`, or `restricted` with the caller joined to an allowed room; any other room is
`404 M_NOT_FOUND`. `membership` is the caller's own membership when they have one, and is absent without a token. A request
without a token (the spec's MAY) is served for `public`, `knock`, `knock_restricted` and `world_readable` rooms only, and
every other room, existing or not, gets the same `401 M_MISSING_TOKEN`. The body is the hierarchy's room chunk without
`children_state`.

## Third-party Lookup

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/_matrix/client/v3/thirdparty/location` | `queryLocationByAlias` | access token | - | 200, 404 |
| `GET` | `/_matrix/client/v3/thirdparty/location/{protocol}` | `queryLocationByProtocol` | access token | - | 200, 404 |
| `GET` | `/_matrix/client/v3/thirdparty/protocol/{protocol}` | `getProtocolMetadata` | access token | - | 200, 404 |
| `GET` | `/_matrix/client/v3/thirdparty/protocols` | `getProtocols` | access token | - | 200 |
| `GET` | `/_matrix/client/v3/thirdparty/user` | `queryUserByID` | access token | - | 200, 404 |
| `GET` | `/_matrix/client/v3/thirdparty/user/{protocol}` | `queryUserByProtocol` | access token | - | 200, 404 |

## Threads

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/_matrix/client/v1/rooms/{roomId}/threads` | `getThreadRoots` | access token | - | 200, 400, 403, 429 |

## untagged

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/_matrix/client/v1/appservice/{appserviceId}/ping` | `pingAppservice` | appservice token | required application/json | 200, 400, 403, 502, 504 |
| `GET` | `/_matrix/client/v1/room_summary/{roomIdOrAlias}` | `getRoomSummary` | signed request | - | 200, 404 |
| `POST` | `/_matrix/client/v3/refresh` | `refresh` | none | required application/json | 200, 401, 429 |

## User data

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/_matrix/client/v3/profile/{userId}` | `getUserProfile` | none | - | 200, 400, 403, 404 |
| `GET` | `/_matrix/client/v3/profile/{userId}/{keyName}` | `getProfileField` | none | - | 200, 400, 403, 404 |
| `PUT` | `/_matrix/client/v3/profile/{userId}/{keyName}` | `setProfileField` | access token | required application/json | 200, 400, 403, 429 |
| `DELETE` | `/_matrix/client/v3/profile/{userId}/{keyName}` | `deleteProfileField` | access token | - | 200, 400, 403, 429 |
| `GET` | `/_matrix/client/v3/user/{userId}/account_data/{type}` | `getAccountData` | access token | - | 200, 403, 404 |
| `PUT` | `/_matrix/client/v3/user/{userId}/account_data/{type}` | `setAccountData` | access token | required application/json | 200, 400, 403, 405 |
| `GET` | `/_matrix/client/v3/user/{userId}/rooms/{roomId}/account_data/{type}` | `getAccountDataPerRoom` | access token | - | 200, 400, 403, 404 |
| `PUT` | `/_matrix/client/v3/user/{userId}/rooms/{roomId}/account_data/{type}` | `setAccountDataPerRoom` | access token | required application/json | 200, 400, 403, 405 |
| `GET` | `/_matrix/client/v3/user/{userId}/rooms/{roomId}/tags` | `getRoomTags` | access token | - | 200 |
| `PUT` | `/_matrix/client/v3/user/{userId}/rooms/{roomId}/tags/{tag}` | `setRoomTag` | access token | required application/json | 200 |
| `DELETE` | `/_matrix/client/v3/user/{userId}/rooms/{roomId}/tags/{tag}` | `deleteRoomTag` | access token | - | 200 |

## User directory

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `POST` | `/_matrix/client/v3/user_directory/search` | `searchUserDirectory` | access token | required application/json | 200, 429 |

## VOIP

| Method | Path | Operation ID | Auth | Request body | Responses |
| --- | --- | --- | --- | --- | --- |
| `GET` | `/_matrix/client/v3/voip/turnServer` | `getTurnServer` | access token | - | 200, 429 |

### Security audit follow-up (0.12.17)

POST /_matrix/client/v3/publicRooms runs after the shared authentication and account-state gates, including remote lookups. Directory publication is durable and independent of join rules: a published invite-only room remains listed. All four `publicRooms` endpoints (client and federation) share one listing (ADR-0460): an entry carries `room_type` when the room's `m.room.create` has one, the `POST` filter honours `generic_search_term` and `room_types` (`null` is rooms without a type, an empty list is no rooms; a wrong type is 400 `M_BAD_JSON`), and a page carries `next_batch` when more rooms follow and `prev_batch` when rooms come before it. Presence sync includes only peers sharing a current joined membership; PUT presence requires online, offline or unavailable and an optional string status_msg. The local 1024 UTF-8 byte status cap is resource policy (ADR-0098).

## Application service ping, network directories and 3PID requestToken (conformance wave 3)

`POST /_matrix/client/v1/appservice/{appserviceId}/ping` requires an application service `as_token` whose appservice is the one named in the path (`403 M_FORBIDDEN` for a user's token, another appservice's token or an unknown id; `401` with no token). It calls `POST /_matrix/app/v1/ping` on the registered `url` with the registration's hs_token and the optional `transaction_id`, copied as given, the empty string included (a non-string is `400 M_BAD_JSON`), and answers `200 {"duration_ms": N}`, `400 M_URL_NOT_SET`, `502 M_CONNECTION_FAILED`, `502 M_BAD_STATUS` carrying the appservice's `status` and a body cut to 1024 bytes of well-formed UTF-8, or `504 M_CONNECTION_TIMEOUT`. It is not rate limited for a verified appservice, holds a client-outbound slot (`429 M_LIMIT_EXCEEDED` when none is free), and releases `runtime.mutex` for the call.

`PUT /_matrix/client/v3/directory/list/appservice/{networkId}/{roomId}` takes `{"visibility": "public" | "private"}` from an `as_token` and persists the room in the directory of that network (ADR-0192): `networkId` must be a protocol the registration declares (`404 M_NOT_FOUND`), the room must exist (`404`) and the appservice must have an interest in it (`403 M_FORBIDDEN`); a user's token is `403`. `POST /publicRooms` lists the homeserver's own directory by default, one network's rooms for `third_party_instance_id` (the `instance_id` from `GET /thirdparty/protocol/{protocol}`, `<registration id>:<protocol>:<index>`), and both together for `include_all_networks: true`. Naming both is `400 M_INVALID_PARAM`; a wrong type for either is `400 M_BAD_JSON`; an id that names no network lists nothing. A `?server=` lookup forwards both fields to the remote server.

The four `requestToken` endpoints (`/register/{email,msisdn}/requestToken`, `/account/3pid/{email,msisdn}/requestToken`) forward the client's `send_attempt` to the identity server, and every route that forwards an `id_access_token` (those, `/account/3pid/bind`, `/account/3pid` and the 3PID form of `/rooms/{roomId}/invite`) answers `400 M_INVALID_PARAM` for one that is not printable ASCII without spaces of at most 4096 bytes.

## Per-user key and filter caps (CSAZ-10)

`POST /_matrix/client/v3/keys/upload` answers 400 `M_TOO_LARGE` and stores nothing (no device, one-time or fallback keys) when the request would leave a device holding more than `server.client_api.max_one_time_keys_per_device` one-time keys; key IDs already held are not counted twice. A device keeps one fallback key per algorithm: a newly uploaded fallback key replaces the previous key of that algorithm. It answers 400 `M_TOO_LARGE` and stores nothing the same way when the request would leave the device holding fallback keys of more than `server.client_api.max_fallback_keys_per_device` algorithms (GHSA-3p9g-gpvx-2cx9, ADR-0594); an algorithm already held is a replacement and is not counted twice. `POST /_matrix/client/v3/keys/signatures/upload` answers 400 `M_TOO_LARGE` and stores nothing when it would take the signer past `server.client_api.max_key_signatures_per_user` distinct (target user, target key) signatures. `POST /_matrix/client/v3/user/{userId}/filter` returns the existing `filter_id` for a definition identical to a stored one after JSON canonicalisation, and otherwise answers 400 `M_TOO_LARGE` once the user holds `server.client_api.max_filters_per_user` filters. Over-cap requests are refused, never satisfied by evicting stored rows. See [operator budgets](user-manual.md#operational-budgets).

## Readings of open spec points chosen to match Complement (0.12.60)

In each case below the spec leaves the choice to the server; the owner decided to follow Complement's reading.

- **Event size limit status.** A locally composed event over 65536 bytes (or with a `type` or `state_key` over 255 bytes) is refused `413 M_TOO_LARGE` on `PUT /send`, `PUT /state`, membership endpoints and `createRoom` (it was `400 M_TOO_LARGE`). The other `M_TOO_LARGE` refusals (per-user caps) stay 400.
- **`POST /user/{userId}/filter` validates the Filter schema.** A field of the wrong JSON type, a `senders`/`not_senders` entry that is not a user ID, or a `rooms`/`not_rooms` entry that is not a room ID answers `400 M_BAD_JSON` and stores nothing (it was stored and answered 200). `/sync` and `/messages` still read leniently any filter stored before.
- **`POST /keys/upload` and a malformed `device_keys`.** Missing or non-object `keys`, non-string `user_id`/`device_id`, non-list `algorithms` or non-object `signatures` answer `400 M_BAD_JSON`. A well-formed object naming another user or device, or lacking the `curve25519:`/`ed25519:` pair for the device, stays `M_INVALID_PARAM`. `algorithms` and `signatures` are checked only when present.
- **`POST /keys/upload` judges the whole body first.** `device_keys`, `one_time_keys` and `fallback_keys` are all checked (shape, size, count, signatures) before anything is stored or announced; a refused request stores no key and records no device-list change. The device keys, one-time keys and fallback keys are then stored and the change announced.
- **`GET /rooms/{roomId}/messages` `end` and `to` (ADR-0470).** `end` is omitted when no further events remain in the direction of travel (start or end of the timeline, or the `to` boundary); otherwise it is the ordering of the last event examined, never an empty string. `to` stops the walk at that token, in the token forms `from` takes.
- **Device display names (ADR-0472).** `initial_device_display_name` is stored with a new device and kept across restarts. A device given none has no name: `GET /devices`, `GET /devices/{deviceId}` and `unsigned.device_display_name` in `/keys/query` omit it instead of showing the device ID. Deleting a device also deletes the to-device messages addressed to that device (ADR-0471).
- **An identifier over 255 bytes is refused (ADR-0613).** `GET /profile/{userId}` and `GET /directory/room/{roomAlias}` answer `400 M_INVALID_PARAM` before any lookup. The spec limits a user ID and a room alias to 255 bytes.
- **Unset profile fields are absent.** `GET /profile/{userId}`, the user directory and `/search` `profile_info` leave out a `displayname` or `avatar_url` that is not set, instead of sending an empty string.
- **`GET /rooms/{roomId}/messages` with `lazy_load_members`.** `state` holds only the `m.room.member` events of the senders of the returned `chunk` (no other state). Redundant membership events are not tracked across calls, so a sender's membership is sent on every page (the spec's `include_redundant_members` default permits it).
- **`use_state_after` on `/sync` (1.1.1, ADR-0818 to ADR-0820).** With `use_state_after=true`, joined and left rooms answer `state_after`, present even when empty, and omit `state`; with `false` or absent, the reverse. It is the state as of the response's position: all of it with no `since`, `full_state=true` or a join in the window, otherwise what differs from the state the client was told at `since`, including what the timeline carries, what the timeline filter hid and a key state resolution moved back, also on a `limited` sync and on a room forked at `since` (1.1.3, ADR-0827: measured from an in-memory log of resolved state changes; a `since` from before a restart gets the room's whole state once). A left room's stops at the user's leave and always holds their own membership; `full_state` does not make it whole, but a room the user joined and left inside one window (or rejoined and left again) gets its whole readable state as of the leave, as the client held none of it. Invited and knocked rooms have no `state_after` in the spec and get none. With `lazy_load_members`, every member change is sent and each timeline sender's member is as of the end of the timeline. Sliding sync is unchanged.
- **Lazy-loading on `/context` and `/sync` (0.12.73).** `GET /context` with `lazy_load_members` returns as `state` only the member events of the senders of `events_before`, `event` and `events_after` (stateless, redundancy allowed). `GET /sync` with `room.state.lazy_load_members` (the `timeline` flag does nothing) sends, besides the non-member state the room would carry without lazy-loading (the state filter still applies, and an incremental sync is a delta), the member events of the delivered timeline's senders, every member change in the gap of a limited sync, and the user's own membership on joining or `full_state=true`. A member the client acknowledged through its `since` is skipped (best effort, in memory, per user, device and `filter`); `include_redundant_members=true` and `full_state=true` skip nothing. `full_state=true` is now honoured for joined rooms. `use_state_after` is implemented (1.1.0, below).
- **Sticky events in `/sync` and sliding sync (MSC4354, MSC4480; ADR-0855, ADR-0858).** Not in v1.19. With `server.sticky_events.enabled`, each `rooms.join.{roomId}` carries `sticky` and `msc4354_sticky`, the same `{"events": [...]}`, only when non-empty: the room's unexpired sticky events up to the response's position from senders the user does not ignore, oldest first, and not in this response's `timeline.events` (the timeline filter is applied first, so an event it removed is in the section; the `state` and `timeline` filters do not apply to the section). An initial sync, `full_state=true` and a room joined after `since` get every such event; an incremental sync only those after `since`. History visibility is not applied; invited, knocked and left rooms have no section; it carries every such event, bounded by `server.sticky_events.max_per_room` (ADR-0857, ADR-0858). An event that expires while the response is built is left out. A room whose only news is a sticky event is not dropped as empty, and with `lazy_load_members` the sender's member event is sent as for a timeline sender. The sliding-sync extension `sticky_events` (or `org.matrix.msc4354.sticky_events`; a request naming both is answered under both) takes `enabled`, `limit` (default and at most 100; below 1 is `400 M_INVALID_PARAM`), `lists` and `rooms` (MSC4508: a room in the range of a named list, or a named room subscription; absent is all, `[]` none, `"*"` all; a room named without a subscription is not in scope), and answers `extensions.<name>.rooms.{roomId}.events` for each joined room in scope: the unexpired, unignored events this connection has not been sent and the room's timeline in this response does not carry, oldest first, at most `limit`. With `$LAZY` members, the senders of the events sent get their member events in the room's `required_state`, once per connection, and the room is sent for them. A backlog beyond `limit` comes in later responses and answers a long poll at once; a repeated `pos` gets the same events; a new connection or a newly enabled extension starts again. With the feature off the extension is accepted and answers nothing. **Every endpoint (ADR-0858):** `/event`, `/context`, `/messages` and the other event reads serve an `accepted` event with an unexpired sticky row to a user joined to its room now, whatever the history visibility; after expiry the visibility rules apply again.
- **Sliding sync `typing` and `receipts` extensions follow MSC4508 scope (ADR-0861).** Not in v1.19. Each takes `lists` and `rooms` as `sticky_events` does: a room is in scope when it is within the range of a list `lists` names, or is a room subscription `rooms` names; an absent key is all, `[]` none, and `"*"` all, and a room named in `rooms` without a subscription is not in scope. Each answers `extensions.<name>.rooms.{roomId}` for the joined rooms in scope only. `rooms` holds at most as many entries as `room_subscriptions` may and `lists` as many as the request's lists may (`400 M_INVALID_PARAM` past either). A typing or receipt change outside the scope does not answer a long poll. A room entering the typing scope is sent its current typing state when someone is typing there, and a room back in the receipts scope the receipts that changed after it dropped out (a room rejoined enters afresh), even when those predate `pos`; either answers a long poll at once (ADR-0863).
- **Initial `/sync` carries `m.push_rules`.** An initial `/sync` (no usable `since`) always holds a global `m.push_rules` account-data event with the user's effective ruleset (the server defaults plus their changes), if the filter's `account_data` admits it. An incremental `/sync` carries it only after a change.
- **Sliding sync follows MSC4186 in full, with MSC4508, MSC4538, MSC4543, MSC4548 and MSC4551 (1.1.3, ADR-0865 to ADR-0868).** Not in v1.19. A `pos` is bound to the user and device it was issued to: a keyed hash is appended, and a `pos` another user or device sends, one altered, or one that does not read as a position is `400 M_UNKNOWN_POS`, as is one from another stream epoch or ahead of the server (ADR-0866). A `pos` with no stream advance carries a `.<page>` so the next request acknowledges a response that changed connection state without one: sticky events, an invite, knock or departure, typing or receipts sent to a room entering their scope, and account data sent when the extension is turned on or a room enters its scope (ADR-0862). A bound `pos` is accepted as `from` / `to` by `/messages`, `/relations` and `/keys/changes`. `timeout` is ignored without a `pos`. `required_state` takes the MSC4186 object (`include`, `exclude`, `lazy_members`; an omitted `type` or `state_key` matches every value, and several configs return the union) beside the MSC3575 pairs; lists and room subscriptions are each capped at 100. Rooms carry `membership`, `bump_stamp`, `lists`, and heroes whenever they have no name; a room whose name or avatar changed is sent again, a removed one as `null`, and so is a room whose `is_dm` changed, each of which answers a long poll. Lists hold knocked, kicked and banned rooms, and left rooms the connection was sent before, as of the departure and within `timeline_limit`; a knock's filters read the stripped state it is sent. The `tags` and `not_tags` filters, like `is_dm` and `is_favourite`, answer a long poll when the user's own data changes them. Extensions answer under each name the request used, bare or MSC-prefixed, and `/versions` lists the MSCs. `account_data` follows its `lists` / `rooms` scope whatever the membership (MSC4548), `receipts` sends a room entering its scope for the first time the user's own receipts and those on its timeline (MSC4551), and both answer a long poll with what predates `pos` when they send it. `e2ee` sends no `device_lists` without a `pos` (MSC4543). Typing and receipts keep their `{type, content}` wrapper (ADR-0868).
- **A hole in the event graph makes a joined room's `/sync` timeline `limited` (ADR-0289).** The spec defines `limited` by the filter `limit` and leaves events the server never received over federation unspecified; an event in the window whose `prev_events` are not all held (no row, or an outlier with no state group; rejected, soft-failed and backfilled events count as held, ADR-0290) starts a limited timeline at that event, with `prev_batch` for `/messages` to reach what lies before. A limited incremental sync carries the state at the start of the timeline. Sliding sync is unchanged.
- **`POST /user_directory/search` searches visible users only.** A search considers the users who share a joined room with the requester, and users joined to a room whose join rule is `public` or whose history visibility is `world_readable`. The requester is found only through a public or world-readable room. Before, every local profile matched. The result list is at most 100 users whatever `limit` asks for, and `limited` says when more matched (ADR-0334).
- **`POST /account/password` deletes pushers of revoked devices.** With `logout_devices` true (the default), the pushers set (`POST /pushers/set`) with the access token of a device whose tokens the change revokes are deleted. The requesting device's pushers, and pushers with no recorded device, stay. A pusher records its device in `pushers.device_id`.
- **`POST /pushers/set` accepts only an operator-listed gateway host.** A pusher of kind `http` whose `data.url` host is not on `server.push.allowed_gateway_hosts` (default `matrix.org`) is refused with `400 M_INVALID_PARAM`, the spec's "one or more of the pusher values were invalid", and a pusher stored before its host left the list is not sent to; a deletion (`kind: null`) is never refused. Merovingian's own policy, not the spec's: the Push Gateway API defines no check that a gateway wants a server's notifications (CASA 7.1.2, ADR-0889).
- **`POST /account/3pid/bind` does not add an address to the account.** It binds at the identity server and records
  the bind so it can be undone. `GET /account/3pid` does not list it, it cannot reset the password or receive email pushes, and
  another user may bind the same address. `POST /account/3pid/add` is what puts an address on the account (ADR-0584).
- **A failed UIA stage carries `errcode` and `error`.** A wrong account password on `POST /account/password`, `/account/deactivate`, `/account/3pid/add`, `/keys/device_signing/upload`, `DELETE /devices/{deviceId}` and `POST /delete_devices` is `401` with the `flows`, `params` and `session` of the challenge plus `errcode: M_FORBIDDEN` and `error`; a request making no attempt gets the bare challenge. `DELETE /devices/{deviceId}` does not compare the user a password `identifier` names with the token's user: the password checked is the token owner's (the spec states no status for a mismatch).
- **`POST /delete_devices` takes at most 200 device IDs** (the per-account device limit, repeats counted): a longer list is `400 M_INVALID_PARAM` before the password is checked and nothing is deleted (run-3 C02, ADR-0669). The spec sets no limit; no account can hold more devices than that.
- **`POST /keys/claim` names at most 25,000 users plus devices** (the cap federation applies to `/user/keys/claim`): more is `413 M_TOO_LARGE` before any one-time key is claimed (run-3 C13, ADR-0670). The spec sets no limit.
- **`POST /keys/query` names at most 25,000 users plus device IDs**, like `/keys/claim`: more is `413 M_TOO_LARGE` (run-3 C19, ADR-0671).
- **A key backup session is at most 16384 bytes** (as stored; the limit of every other uploaded key document): a larger one in any `PUT /room_keys/keys[...]` is `400 M_TOO_LARGE` and nothing of the request is stored (run-3 C22, ADR-0673). The `etag` of `GET /room_keys/version` changes whenever the backup's content does. One request holds at most 5,000 sessions (`413 M_TOO_LARGE`, ADR-0921), and a user's backups at most `server.client_api.max_key_backup_bytes_per_user` (`400 M_TOO_LARGE`, ADR-0931).
- **`POST /logout` and `POST /logout/all` delete the device(s).** `GET /devices` no longer lists the logged-out device (all of the user's devices after `/logout/all`). A request with no token is `401 M_MISSING_TOKEN`. These, `DELETE /devices/{deviceId}` and `POST /delete_devices` also send each removed device to the servers that share a room with its owner as an `m.device_list_update` with `deleted: true`.
- **Devices per user and device display names are capped (F-05, ADR-0582).** `POST /login` refuses a `device_id` the account does not hold once it holds 200 devices with `403 M_FORBIDDEN`, writing nothing (a held device ID still logs in). `POST /login` and `POST /register` (`initial_device_display_name`) and `PUT /devices/{deviceId}` (`display_name`) refuse a name over 256 bytes with `400 M_TOO_LARGE` and store nothing.
- **A login on a held device replaces its credentials (F-08, ADR-0590).** `POST /login` with a `device_id` the account already holds invalidates every access token and refresh token previously issued to that device (the earlier access token is `401 M_UNKNOWN_TOKEN`; another device is untouched), as the spec's `device_id` text requires. `POST /refresh` keeps the last 32 retired refresh tokens of a device for reuse detection; an older one is a plain `401 M_UNKNOWN_TOKEN`.
- **A device ID is never a cross-signing key ID.** `POST /login` refuses a `device_id` equal to a key ID of the account's cross-signing keys with `403 M_FORBIDDEN`; `POST /keys/device_signing/upload` refuses, with `403 M_FORBIDDEN` and nothing stored, a key whose ID is one of the uploader's device IDs.
- **`POST /register`.** `username` is checked (`400 M_INVALID_USERNAME`, `M_USER_IN_USE`, `M_EXCLUSIVE`) before UIA starts, as the spec requires; a single-shot `m.login.dummy` request with no `session` completes, and a `session` the server did not issue is answered `401` with the challenge (ADR-0276).
- **`M_NOT_JSON` and `405 M_UNRECOGNIZED`.** A request body that is not valid JSON (including invalid UTF-8) is `400 M_NOT_JSON` on every client endpoint. A served path used with a method it does not serve is `405 M_UNRECOGNIZED` (with `Allow` for fixed paths) on the client, media, key and federation surfaces; an unserved path stays `404 M_UNRECOGNIZED`. See [http-transport.md](http-transport.md).

## Reports, password reset by email, TURN and the health probe (analysis medium findings)

- **`POST /users/{userId}/report` (v1.14, ADR-0482).** Needs an access token and is rate-limited. The body is a JSON object whose `reason`, when present, is a string (`400 M_BAD_JSON` otherwise). A local user ID no account holds is `404 M_NOT_FOUND` and stores nothing; a user of another server is accepted without a lookup. It is stored as an audit row `trust_safety.account.accept_report` (reporter, reported user), one per pair, listed by `GET /admin/safety/reports`; a repeat answers `200` without a second row. The reporter need share no room with the reported user.
- **Password reset by email (ADR-0481).** `POST /account/password/email/requestToken` (no token) answers `200` with `sid` and `submit_url` for every well-formed request, whether or not an account holds the address, and emails an 8-character code only to an active account's address; it never answers `M_THREEPID_NOT_FOUND` or `M_THREEPID_IN_USE`. A repeat with the same or a lower `send_attempt` returns the same `sid` and sends nothing. With no relay (`server.email.smtp_url`) it is `400 M_THREEPID_MEDIUM_NOT_SUPPORTED`. The client posts `{sid, client_secret, token}` to `submit_url` (`/_matrix/client/unstable/org.merovingian/account/password/email/submitToken`, this server's own path, the Identity Service `submitToken` shape): `{"success":true}`, or `400 M_TOKEN_INCORRECT`, `M_INVALID_PARAM` or `M_SESSION_EXPIRED` (five wrong codes end the session; sessions last 15 minutes). `POST /account/password` with no access token and `auth: {type: "m.login.email.identity", threepid_creds: {sid, client_secret}}` then sets the password of the account that holds the address (`401` with the flows for a missing or unvalidated stage, `400 M_WEAK_PASSWORD` for a weak password and the session is kept for a retry) and, with `logout_devices` (the default), revokes every token of the account. `POST /account/password/msisdn/requestToken` is `400 M_THREEPID_MEDIUM_NOT_SUPPORTED` (no SMS).
- **MatrixRTC transport discovery (MSC4143, not in v1.19; ADR-0822).** `GET /_matrix/client/v1/rtc/transports` answers `{"transports":[{"type":"livekit","livekit_service_url":"<url>"}]}` and `GET /_matrix/client/unstable/org.matrix.msc4143/rtc/transports` answers `{"rtc_transports":[...]}`, both needing an access token; with `server.rtc.livekit.service_url` empty they answer `{"transports":[]}` and `{}`. `/versions` always lists `org.matrix.msc4143` and `org.matrix.msc4143.stable`, and the well-known document gains `org.matrix.msc4143.rtc_foci` when a URL is set. With the built-in token service on (`server.rtc.livekit.url`, ADR-0829) the transports are instead `livekit` with `url`, and, on the stable route only, `m.livekit` with the same `url`; the well-known document gains no member for it.
- **LiveKit token service (MSC4195, not in v1.19; ADR-0829 to ADR-0831).** `POST /_matrix/client/v1/rtc/livekit/get_token` and `POST /_matrix/client/unstable/io.element.msc4195/rtc/livekit/get_token`, access token and the standard account gate, body `{room_id, slot_id, member_id, url, server_name?}` (every member a string; `room_id`, `slot_id`, `member_id` at most 255 bytes, `url` at most 2048; anything else `400 M_BAD_JSON` or `M_INVALID_PARAM`). Answers `{"jwt":...}`. A caller whose current membership is not `join` gets `403 M_FORBIDDEN`, alike for a room that does not exist. For this server (`server_name` absent or this server's name), a `url` that is not `server.rtc.livekit.url` byte for byte is `400 M_INVALID_PARAM`, and the LiveKit room is created before answering: an unreachable or failing LiveKit is `502 M_UNKNOWN`. For another server named in `server_name`, the request is relayed over federation only when that server has a member joined (`403 M_FORBIDDEN` otherwise); its `403 M_FORBIDDEN` and `400 M_INVALID_PARAM` are passed on in this server's words and anything else is `502 M_UNKNOWN`. Without an outbound slot the answer is `429 M_LIMIT_EXCEEDED`; per-user limit 60/60s. With the service off both routes are `404 M_UNRECOGNIZED`. `/versions` lists `org.matrix.msc4195` and `org.matrix.msc4195.stable`, true when the service is on. The federation route `POST /_matrix/federation/v1/rtc/livekit/get_token` (and its `io.element.msc4195` unstable form) issues a subscribe-only token for a joined user of the requesting server.
- **Delegated delayed leave (MSC4195, not in v1.19; ADR-0832, ADR-0833).** `POST /_matrix/client/v1/rtc/livekit/delegate_delayed_leave` and `POST /_matrix/client/unstable/io.element.msc4195/rtc/livekit/delegate_delayed_leave`, access token and the account gate, body `{url, room_id, slot_id, member_id, delay_id}` (strings; `delay_id` at most 64 bytes). In order: `404 M_UNRECOGNIZED` with the built-in service off; `400 M_BAD_JSON`, `M_MISSING_PARAM` or `M_INVALID_PARAM` for the body; `400 M_INVALID_PARAM` for a `url` that is not `server.rtc.livekit.url`; `403 M_FORBIDDEN` when the caller is not joined; one `400 M_INVALID_PARAM` for a delayed event that is unknown, another user's, in another room or no longer scheduled, and one for a delay under 5 minutes; `429 M_LIMIT_EXCEEDED` at 20 delegations per user. Answers `200 {}`; a new `delay_id` for the same room, slot and member replaces the old delegation. Without an access token the answer is `401`, never `404`, so Element Call's empty probe finds the route. Per-user limit 30/60s. `POST /_merovingian/livekit/webhook` (not a Matrix route) takes LiveKit's signed webhooks on the client listener, without an access token: `404 M_UNRECOGNIZED` with the service off, `413` over 64 KiB, `401 M_UNAUTHORIZED` unless signed by the configured LiveKit key for that body, else `200 {}`.
- **Delayed events (MSC4140; in the v1.20 spec text, not in v1.19; ADR-0823 to ADR-0826).** All nine routes need an access token and the standard account gate; `?user_id=` masquerade works as on other routes. Schedule: `PUT /v3/rooms/{roomId}/delayed_event/{eventType}/{txnId}` and `PUT /unstable/org.matrix.msc4140/rooms/{roomId}/delayed_event/{eventType}/{txnId}`; a request to `PUT /v3/rooms/{roomId}/send/{eventType}/{txnId}` or `PUT /v3/rooms/{roomId}/state/{eventType}/{stateKey}` (also the no-state-key and empty-state-key forms) that carries `?org.matrix.msc4140.delay=<ms>` is always scheduled, never sent at once, and answers `403 M_FORBIDDEN` when the feature is disabled (the other body-sending routes, `POST .../send` and `PUT .../redact/...`, answer `400 M_INVALID_PARAM` when the parameter is present, and the application-service `?ts=` is ignored on a delayed request); a delay that is not a decimal integer of at least 1, or is repeated, is `400 M_INVALID_PARAM`, and one over `server.delayed_events.max_delay_ms` is `400` (`M_DELAY_TOO_LARGE` on the v3 dedicated path, `ORG.MATRIX.MSC4140_DELAY_TOO_LARGE` on the others); a user at `max_scheduled_per_user` gets `429 M_LIMIT_EXCEEDED`; content over 65,536 bytes is `413 M_TOO_LARGE`. Manage: `POST /v1/delayed_events/{delayId}/{send|cancel|restart}` and `POST /unstable/org.matrix.msc4140/delayed_events/{delayId}/{send|cancel|restart}`, and, under the unstable prefix only, `POST /unstable/org.matrix.msc4140/delayed_events/{delayId}` with `{"action":"send"|"cancel"|"restart"}` (there is no `POST /v1/delayed_events/{delayId}`; any other last segment is `404 M_UNRECOGNIZED`). Look up: `GET /v1/delayed_events/{delayId}` and `GET /unstable/org.matrix.msc4140/delayed_events/{delayId}`. A delay ID that is unknown and one that belongs to another user both answer `404 M_NOT_FOUND` with `Delayed event not found.`; a repeated action on a finalised event answers `200` or `409 M_UNKNOWN`, and one on an event being sent answers `409`. `/versions` lists `org.matrix.msc4140` and `org.matrix.msc4140.stable` (each true when the feature is enabled), and `/capabilities` lists `m.delayed_events` and `org.matrix.msc4140.delayed_events` (`max_delay_ms`, `max_scheduled`; zeros when disabled). The event a delayed event became carries `unsigned.delay_id` for the user who scheduled it. The listing endpoint (MSC4486) is not routed (`404 M_UNRECOGNIZED`); the sticky-event parameter below also works with a delay.
- **Sticky events (MSC4354; not in v1.19; ADR-0853, ADR-0854).** `PUT /v3/rooms/{roomId}/send/{eventType}/{txnId}` takes `?sticky_duration_ms=<ms>` or `?org.matrix.msc4354.sticky_duration_ms=<ms>` (name and value percent-decoded) and sends a sticky message event: the PDU gains the top-level `sticky` and `msc4354_sticky`, both `{"duration_ms": N}` with N exactly as given, before the content hash and signature are computed. The value is a decimal integer from 1 to 2^53-1, given once and under one name only, otherwise `400 M_INVALID_PARAM`; one above an hour is kept in the PDU and capped to an hour when the lifetime is computed. With `server.sticky_events.enabled = false` it is `403 M_FORBIDDEN` and the event is never sent as an ordinary one. It is checked before the client transaction lookup and works with `org.matrix.msc4140.delay` (the event is sent sticky when it is due, its lifetime starting then) and in the body of the dedicated `delayed_event` routes (`sticky_duration_ms` or `org.matrix.msc4354.sticky_duration_ms`, a JSON integer; with `state_key` it is `400 M_INVALID_PARAM`). `PUT .../state/...` (every form, delayed or not), `POST .../send` and `PUT .../redact/...` answer `400 M_INVALID_PARAM` when either name is present, whether or not the feature is on. A sticky event is served with `unsigned.sticky_duration_remaining_ms` and `unsigned.msc4354_sticky_duration_ttl_ms` (the same positive number, at most 3,600,000) until it expires or is redacted, on `/sync`, `/messages`, `/context`, `/event`, `/relations`, `/threads`, `/search`, `/state`, and sliding sync timelines and its `sticky_events` extension (ADR-0855). `/versions` lists `org.matrix.msc4354`, true when the feature is enabled.
- **`GET /voip/turnServer` with `server.turn.uris` (ADR-0821)** answers one `uris` entry per configured URI, in the configured order; `server.turn.server` still gives one.
- **`GET /voip/turnServer` with `server.turn.shared_secret_file` (ADR-0480)** answers per-user credentials in the coturn REST API format: `username` `<expiry>:<user_id>`, `password` the base64 HMAC-SHA1 of it under the secret, `ttl` `server.turn.ttl_seconds`.
- **`GET /_merovingian/health` (ADR-0479)** is not a Matrix endpoint: an unauthenticated probe, `200 ok` or `503 unavailable`.

## Remote profiles and redactions of unknown events (Complement run 10)

- **`PUT /profile/{userId}/displayname` and `/avatar_url` bound the profile (ADR-0406).** The server stores two profile fields, `displayname` and `avatar_url`. A value that would make the serialised profile object (both fields, with the new value) 65536 bytes (64 KiB) or more is `400 M_PROFILE_TOO_LARGE` with nothing stored; replacing a value with a smaller one is always accepted. A non-empty `avatar_url` that is not an MXC URI (`mxc://<server-name>/<media-id>`, media ID of `A-Za-z0-9_-`) is `400 M_INVALID_PARAM`. A body without the key named in the path is `400 M_MISSING_PARAM`, and a present key whose value is not a string (a number, `null`, a boolean, an array or an object) is `400 M_INVALID_PARAM`; neither changes the stored value, so a malformed request no longer clears a field. An empty string for `displayname` or `avatar_url` is still accepted and clears the field. A display name close to the limit is stored, but the `m.room.member` event that carries it into rooms may exceed the 65536-byte event limit; the request is still `200` and the room failure is logged (ADR-0182), so those rooms keep the previous name. The measured object also holds the extended fields below.
- **Extended profile fields (spec v1.16, ADR-0478).** `GET`, `PUT` and `DELETE /profile/{userId}/{keyName}` serve `m.tz` and custom keys as well as `displayname` and `avatar_url`. A key is 1 to 255 bytes, starts with `[a-z]` and holds only `[a-z0-9-_.]`; `m.` is reserved, so `m.tz` is the only `m.` key. A key over 255 bytes is `400 M_KEY_TOO_LARGE`, any other bad key `400 M_INVALID_PARAM`; another user's profile is `403 M_FORBIDDEN`. The body must hold exactly one property named as the path key (`M_MISSING_PARAM` without it, `M_BAD_JSON` for more than one or a non-object); `m.tz` must be a string, a custom value is any JSON except `null` (`M_INVALID_PARAM`, use `DELETE`). The 64 KiB limit counts `avatar_url`, `displayname` and every field (`400 M_PROFILE_TOO_LARGE`). `DELETE` removes the key and answers `200 {}` whether or not it was set; deleting `displayname` or `avatar_url` clears it and is sent to the user's rooms like a change. `GET /profile/{userId}` returns the fields beside `displayname` and `avatar_url`; an unset field is `404 M_NOT_FOUND`. `GET /capabilities` carries `m.profile_fields: {"enabled": true}` (no allowed or disallowed list: this server has no profile policy). Federation `GET /query/profile` returns the fields, or only the one named by `field`; a remote user's profile relays `m.tz` (a string) and custom keys that meet the key grammar, never `null`, within the 64 KiB limit.
- **`GET /profile/{userId}[/{keyName}]` for a user of another server** asks that server's `GET /_matrix/federation/v1/query/profile` (with `field` for a single key) and answers with its `displayname` and `avatar_url` only; the remote's 404 is a 404 here, its 403 a 403, and any other failure `502 M_UNKNOWN`. It is a client request that calls another server, so it holds a client-outbound slot (`429 M_LIMIT_EXCEEDED` when refused) and runs under the directory deadline (ADR-0079).
- **`PUT /rooms/{roomId}/redact/{eventId}/{txnId}` for an event this server does not hold** is accepted (200) when the sender holds the room's `redact` level, because the spec defines no 404 and the redaction must reach the servers that hold the event. A sender below that level is refused `403 M_FORBIDDEN`: whose event it is cannot be checked. An event held in another room is still `404 M_NOT_FOUND`. The redaction is judged against its target if the target arrives later.

## Configurable response budgets (0.12.18)

The client-server runtime applies `server.client_api` policy to sync room/timeline counts, message/search/context work and pages, notifications/relations/threads/public-room/hierarchy listings and transient session cardinality. Sliding-sync parsing receives the same configured policy for timeline/subscription/state-pair caps. Client-requested limits remain upper bounds; increasing a server maximum does not change a client's requested timeline size or bypass history visibility, ignore-list or accepted-event filtering. See [operator budgets](user-manual.md#operational-budgets) for defaults and ranges. Runtime policies require restart.

## Conformance audit wave 4 (0.12.38)

Room account data (`GET`/`PUT /user/{userId}/rooms/{roomId}/account_data/{type}`) is routed. Both account-data `PUT`s require a JSON object body (`400 M_NOT_JSON` / `M_BAD_JSON`) and refuse the server-managed `m.fully_read` and `m.push_rules` with `405 M_BAD_JSON`. A room `PUT` needs a membership row in the room and stops new types at `server.client_api.max_room_account_data_per_room` (ADR-0197). `POST /register` without `username` gets a generated localpart (ADR-0198). `PUT /rooms/{roomId}/typing/{userId}` requires a boolean `typing`, and typing expires after its `timeout`, at most 120 s (ADR-0199). `POST /search` covers rooms the user has left, up to the point they left.

## Request validation tightened (0.12.81)

- `GET /rooms/{roomId}/messages` requires `dir` (`b` or `f`): missing is `400 M_MISSING_PARAM`, any other value `400 M_INVALID_PARAM`.
  `GET .../relations/{eventId}` rejects a `dir` outside `b`/`f` with `400 M_INVALID_PARAM` (absent still means `b`) and offers
  `next_batch` only when the `limit` cut the page, not when `to` ended the range.
- `POST /rooms/{roomId}/ban`, `/kick` and `/unban` require a non-empty, valid `user_id` (`400 M_BAD_JSON` when absent,
  `400 M_INVALID_PARAM` when malformed); the third-party invite triple is accepted by `/invite` only.
- `GET`, `PUT` and `DELETE /devices/{deviceId}` percent-decode the device ID.
- `POST /keys/claim` validates the whole body before it claims any one-time key. A remote `POST /keys/query` sends the requested
  device IDs to the remote server and returns only those devices.
- **Admin whois (CS8, ADR-0548).** `GET /v3/admin/whois/{userId}`: a server admin may look up any local user, any other caller only themselves. A non-admin asking about someone else gets `403 M_FORBIDDEN` before any lookup (so it cannot probe for accounts). For an admin: a malformed or non-local ID is `400 M_INVALID_PARAM`, an unknown or deactivated local user `404 M_NOT_FOUND`. The answer holds `user_id` and one entry per device, each with one session whose `connections` is empty: the server records no IP address, user agent or last-seen time, and whois does not start recording them.
- **Login tokens (CS8, ADR-0548).** Off unless `security.login_token.enabled`; off, `POST /v1/login/get_token` is `404 M_UNRECOGNIZED`, `GET /login` offers no `m.login.token` flow and `GET /capabilities` carries `m.get_login_token: {"enabled": false}`. On, the flow is offered as `{"type":"m.login.token","get_login_token":true}`, the capability is `enabled: true`, and `get_token` runs UIA with `m.login.password` on every call (never a recent session): no auth is a `401` challenge, a wrong password `401 M_FORBIDDEN`. Success is `{"login_token", "expires_in_ms": 120000}`. The token is 256 random bits, kept in memory as a hash, spent by the first `POST /login` that names it (success or not). A user holds 4 live tokens and the server 1024 (`429 M_LIMIT_EXCEEDED` with `retry_after_ms`), and the per-user rate limit is 4 requests a minute. `POST /login` with a token creates a device as password login does and refuses a locked, suspended or deactivated account the same way. The SSO `loginToken` redeemed through the same `type` is unchanged.
- **OAuth 2.0 aware clients (P10, ADR-0802).** With `server.oauth.enabled=true` and the legacy API on: `GET /login` adds `{"type":"m.login.sso","oauth_aware_preferred":true}` (and `m.login.token` when get_token did not); `m.login.password` stays. Both `/login/sso/redirect` routes read `redirectUrl` (required; `https`, loopback `http` or a private-use scheme, and the allowlist when set, else a 400 page) and `action` (`register` opens registration, anything else sign-in), ignore `idpId`, and answer the built-in pages; a confirmation names the account and the destination before a 303 adds one `loginToken` (30 s, single use, older `loginToken` parameters removed). The spec's 302 to an SSO interface becomes a 200 page: the pages are the SSO interface.
- **Without the legacy API (P9, ADR-0801).** With `server.oauth.legacy_api_enabled=false`: `GET /login` `404 M_UNRECOGNIZED` (spec "Authentication API discovery"); `POST /login` for a user, both `/login/sso/redirect` routes and `POST /login/get_token` `404 M_UNRECOGNIZED` (the spec gives them no answer of their own); `m.login.application_service` on `POST /login` `400 M_APPSERVICE_LOGIN_UNSUPPORTED`; `POST /register` for a user `403 M_FORBIDDEN` before UIA, and for an application service served only with `"inhibit_login": true`, else `400 M_APPSERVICE_LOGIN_UNSUPPORTED` with nothing created. Sessions already issued, `/refresh`, `/logout` and UIA carry on.
- `GET /capabilities` carries `m.account_moderation` (`lock`, `suspend`) for server admins and omits it for other users.
- A joined room's `/sync` timeline no longer carries the unspecified `event_count`.

## Event lookup by timestamp (0.12.64)

`GET /rooms/{roomId}/timestamp_to_event?ts=&dir=` (ADR-0299, ADR-0300) returns `{event_id, origin_server_ts}` of the event
nearest `ts` in the direction `dir` (`f` or `b`). Both parameters are required (400 `M_MISSING_PARAM` / `M_INVALID_PARAM`).
The boundary is inclusive and events sharing a timestamp are ordered by (`origin_server_ts`, `depth`, `stream_ordering`),
so `f` finds the first and `b` the last. A user who cannot read the room gets 403 `M_FORBIDDEN` like `/messages`; events
`sync::HistoryVisibility` withholds are stepped over, up to 1000 candidates, then 404. The lookup is one seek of the
per-room time index of `EventTable`. When the local answer is absent, or has a `prev_event` this server does not hold,
up to three servers of the room (longest in the room first, by the stream ordering of their earliest current join) are
asked over `GET /_matrix/federation/v1/timestamp_to_event/{roomId}`, one at a time, under one client-outbound slot and the
10 s directory deadline. A remote answer counts only if it is on the requested side and strictly closer; the event is then
fetched with `GET /event/{eventId}` and stored through the verified backfill path, and returned only if that succeeded and
the user may see it. No slot: 429 when there is no local answer, the local answer otherwise. Rate limiting follows the
route tier; the federation endpoint is not rate limited (spec) and judges the requesting server like the other room
reads (403 for a server with no joined user, events its users could not see stepped over).

The 400 and 403 answers are not in the operation's response list above, which is generated from the spec: 400 follows the
common error codes for a missing or malformed required parameter, and 403 is the owner's choice for a user who may not read
the room (ADR-0299).

## Application service timestamp massaging (0.12.64)

An application service (a request authenticated with an `as_token`) may append `ts=<milliseconds>` to
`PUT /rooms/{roomId}/send/{eventType}/{txnId}` and `PUT /rooms/{roomId}/state/{eventType}/{stateKey}` (Application
Service API, "Timestamp massaging"; ADR-0303). The event's `origin_server_ts` is then `ts`. A `ts` that is not a
decimal integer in `[-(2**53)+1, (2**53)-1]` (empty, fractional, exponent, signed `+`, out of range) is refused with
`400 M_INVALID_PARAM` and nothing is stored. Without `ts` the server's own clock is used. Only these two routes read
`ts`; on any other route, or from a caller that is not an application service, it is ignored. The spec is silent on
whether a non-appservice `ts` should be rejected, so the server leaves such a request as it would be without it.
The event is still appended at the tip of the DAG: `depth`, `prev_events` and the stream position are those of "now",
and `GET /timestamp_to_event` orders by the massaged timestamp as it does for any event.

`POST /createRoom` is routed by its path alone, so an application service's `?user_id=` (identity assertion) no longer
makes it answer `405`.
