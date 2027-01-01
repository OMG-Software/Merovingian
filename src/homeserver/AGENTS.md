# src/homeserver/ — Homeserver Orchestration

The top-level module that wires all services together and handles the client-server HTTP surface.
This is the largest and most complex module — read this file carefully before making changes here.

## Key files

| File | Responsibility |
|---|---|
| `ClientServerRuntime.cpp` | `handle_client_server_request()` — main dispatch for all `/_matrix/client/...` and `/_matrix/media/...` endpoints |
| `HttpServer.cpp` | Binds sockets, accepts connections, dispatches to federation or client-server handlers; serves one request round on a connection (`detail::serve_request_round`, declared with the receive timeout and `resume_parked_poll` in the module-internal `HttpServerInternal.hpp`) |
| `HttpConnectionDispatcher.cpp` | `HttpConnectionDispatcher` and its `Impl` (defined in `HttpConnectionDispatcher.hpp`): parks connections between requests, or with a response the client has not read (ADR-0970), and hands a ready one to the main pool (ADR-0077) |
| `PendingResponse.cpp` | `PendingResponse`: one response and how much of it the client has taken; writes what the socket takes without waiting (ADR-0970) |
| `ParkedResponseBudget.cpp` | `ParkedResponseBudget`: bounds the memory of the responses that wait for their clients; a full budget takes from the client that holds the most (ADR-0970) |
| `HttpConnection.cpp` | `HttpConnection`: one client connection and what travels with it (socket, TLS state, per-IP slot, parking reservation); `ParkingReservation`, `ConnectionContext`, `ConnectionAdmission` and `RoundOutcome` each have their own header |
| `LocalHttpRouter.cpp` | In-process HTTP router for inter-module calls (media, auth, sync); uses pipe-delimited internal format |
| `LocalServices.cpp` | Wires local service instances (auth, media, sync, rooms) into the runtime |
| `HomeserverRuntime.cpp` | `HomeserverRuntime` — holds all live service references and runtime state; passed by reference to every handler. Its move operations allocate nothing: a new member whose default initialiser allocates is moved in both, and none holds a `std::deque` by value (ADR-0994) |
| `AnswerCost.cpp` | `AnswerCost`: what an answer with stored JSON will take at its peak, and the size to expect of its body (ADR-0932, ADR-0936) |
| `AnswerMemory.cpp` | `acquire_answer_memory`, `keep_memory_of_body`, `answer_memory_refusal`: the permit an answer with stored JSON needs, and how many of them one user may hold (ADR-0932, ADR-0936, ADR-0937) |
| `StateEventRefs.cpp`, `StateEventRendering.cpp` | The events an answer has chosen, and `append_state_events`, which writes them in batches without `runtime.mutex` (ADR-0936) |
| `RuntimeMutex.cpp` | The recursive mutex guarding `HomeserverRuntime` (ADR-0002). Its last unlock gives back the memory of large documents freed under it (ADR-0944) |
| `RequestLockScope.cpp` | `RequestLockScope`: publishes the mutex of the request's runtime lock on its thread (see below) |
| `RuntimeLockRelease.cpp` | `RuntimeLockRelease`: releases the runtime lock around blocking calls (see below) |
| `AuthService.cpp` | Login, session grant, token issuance and revocation, admin bootstrap (delegates primitives to `src/auth/`) |
| `AdminSecondFactor.cpp` | The administrator second factor (G3, ADR-0887): `step_up_admin_session` (`POST /_merovingian/admin/mfa`), `admin_session_is_stepped_up`, `enrol_admin_totp` (the `--enrol-admin-totp` command), and the scrape token (`load_admin_scrape_token`, `admin_scrape_token_matches`). Constants (lifetime 15 minutes, 5 failures per 15 minutes) are in `AdminSecondFactor.hpp` and have no config key. A used step is committed to the database before authority is granted, and the step-up reads the session once, before the step is spent. Enrolment hands the otpauth URI to its `deliver` callback before the secret is committed; a delivery that fails stores nothing |
| `AdminStepUpTable.cpp` | `AdminStepUpTable`: the step-ups that are live, in memory only, at most 256, keyed by the session's `access_token_hash`. Lookup scans every entry in constant time. Lost at restart, so the administrator steps up again |
| `RegistrationTokens.cpp` | Registration tokens (ADR-0886): `mint_registration_token` (32 random bytes, at most 48 hours, optional use limit, audited), `revoke_registration_token`, `registration_token_is_valid` (the `/validity` endpoint; spends nothing), `claim_registration_token_use` and `release_registration_token_use` (the register path takes a use before `make_user` releases the lock and gives it back on failure), `registration_token_use_still_holds` (`make_user` asks it after the password hash, before the account commits, so a revoke or the expiry during the hash wins; seam `test_registration_password_hash_hook`), the clock `registration_token_clock_ms` (and its seam `test_registration_token_clock_ms`, a pinned time) and `seed_registration_token_for_tests`. Caller holds `runtime.mutex`; no Argon2id, no network. Never log a token or its hash |
| `ClamdMediaScan.cpp` | `clamd_media_cleared` (G15, ADR-0565): the one place media is sent to clamd. Returns nullopt when no scan applies, else true only for a clean verdict; releases `runtime.mutex` for the scan, logs and audits `media.scan_infected` / `media.scan_failed`. Callers hold no runtime state across it |
| `MediaService.cpp` | Media service entry point (delegates to `src/media/`), including remote media fetch, asynchronous uploads (`create_pending_media_upload`, `upload_pending_media`) and waits for not-yet-uploaded media (ADR-0212) |
| `StreamedBody.cpp` | `write_streamed_body`: sends a response body of known length as chunks, one read then one write at a time, stopping at the first failure. Used by `PendingResponse.cpp` for `MediaBodyStream` downloads (ADR-0574). No download holds a lock or a database connection while a chunk is written |
| `RemoteMediaDecision.cpp` | An administrator's decision on a remote file (ADR-0974): its policy rule, its lookup by canonical server name (`canonical_media_server_name`, one name for every spelling that leads to the same server, ADR-0982), and the start-up step that writes the rules for earlier versions' decisions and gives stored rules the canonical name. Every path that serves or stores remote media asks `remote_media_decision_refusal` in `MediaService.cpp`, again after each release of `runtime.mutex` |
| `MediaUploadNotifier.cpp` | `MediaUploadNotifier`: wakes downloads waiting for a reserved media ID's content. Leaf mutex: never waited on with `runtime.mutex` held (ADR-0212) |
| `UnfinishedEvents.cpp` | Accepted events an earlier version stored without their bookkeeping: `event_is_unfinished`, `finish_event` (on re-delivery) and `finish_unfinished_events` (at start, full profile) (ADR-0953); an event that the limits of tips would keep out is none of them; `room_builds_on` (ADR-0919) |
| `UrlPreviewService.cpp` | `GET .../preview_url` (ADR-0213): the SSRF gate (`gated_fetch`: resolve, check, pin, follow redirects itself) and the preview cache. Every fetch of a client-named URL goes through it |
| `RoomService.cpp` | Room operations, event persistence, signing-key lifecycle, appservice and push delivery |
| `AppserviceDelivery.cpp` | Application Service API outbound queue (ADR-0163): `enqueue_appservice_delivery` (request path, no network) and `drain_appservice_queues` (the one drainer thread, run by a `PeriodicJob` from `main.cpp`) |
| `ClientTxnPrune.cpp` | `prune_client_transactions`: the sweep the `client-txn-prune` `PeriodicJob` runs every hour, deleting to-device `client_txn_ids` records older than 7 days (F-54, ADR-0381) |
| `RetentionSweep.cpp` | `run_retention_sweep`: the sweep the `retention-sweep` `PeriodicJob` runs every hour. Deletes sessions and tokens that can no longer authenticate and `audit_log` rows past `security.audit_log_retention_days`, OAuth 2.0 session rows whose device holds no live access or refresh token (judged again in the hold that deletes them, ADR-0808), and OAuth 2.0 clients with no session unused for 30 days (`oauth_client_retention`, least recently used first; never a client with a session, nor one `oauth_client_has_pending_authorisation` names: a live pending authorisation or an unredeemed code, answered in O(1) from the stores; ADR-0777, ADR-0782), in transactions of at most 500 rows (`retention_batch_rows`), at most 20 batches per kind per sweep. `runtime.mutex` is taken for one batch at a time, never across the whole sweep (ADR-0488, ADR-0489) |
| `DelayedEvents.cpp` | Delayed events (MSC4140, ADR-0823 to ADR-0826): `schedule_delayed_event`, `manage_delayed_event` (send, cancel, restart), `delayed_event_lookup`, the clock `delayed_event_now_ms` (and its seam `test_delayed_event_clock_ms`), `wake_delayed_events`, `send_due_delayed_events`, and `run_delayed_events_job`, the body of the `delayed-events` `PeriodicJob` in `main.cpp`. The caller holds `runtime.mutex` for all but the job body, which takes it for one send a run |
| `ClientServerRuntime.cpp` (delayed events) | The MSC4140 routes (ADR-0823): S1 and S2 `PUT .../delayed_event/...`, the `org.matrix.msc4140.delay` branch of `PUT /send` and `/state`, M1 to M3 `POST .../delayed_events/{delayId}[/{action}]` and G1 and G2 `GET .../delayed_events/{delayId}`, with the `/versions` flags and `/capabilities` entries. See "Delayed events" below |
| `StickyEventRecording.cpp` | `record_sticky_event_of_pdu` (MSC4354, ADR-0854): given a persisted PDU, its event ID, a received time and the `database::StickyEventCaps`, decides stickiness with `events::sticky_duration_of` and writes the `sticky_events` row with `database::record_sticky_event` (room, sender and `origin_server_ts` read from the PDU, expiry from `events::sticky_expiry_ms`). Independent of any client request, so federation ingest reuses it. See "Sticky events" below |
| `StickyEventPush.cpp` | `push_local_sticky_events_to_server` (MSC4354, ADR-0856): queues to one joining server every unexpired sticky event in a room whose sender is a user of this server, as the stored PDU, in one `enqueue_batch`. See "Sticky events" below |
| `StickyEventPrune.cpp` | `prune_sticky_events`, the body of the `sticky-events` `PeriodicJob` in `main.cpp` (every 60 s, one transaction under `runtime.mutex`) |
| `ClientServerRuntimeInternal.hpp` | Call-throughs from `ClientServerRuntime.cpp`'s anonymous namespace that `DelayedEvents.cpp` shares with the `/send` and `/state` routes: `rate_limit_route_template` (`normalized_target`), `route_event_body` (`event_body_from_content`), `event_txn_part_is_too_long`, `errcode_for_refusal_status`, and the two reasons the `/send` route gives for a too-long type or transaction ID. Not public API |
| `OAuthClientRegistration.cpp` | `POST /_merovingian/oauth2/register` (`register_oauth_client`), the client ID (`oauth_client_id_of`, ADR-0779), the cap and its eviction (ADR-0780), and `find_registered_oauth_client` |
| `OAuthJsonResponse.cpp` | `oauth_json_response` / `oauth_error_response` / `oauth_empty_response`: every OAuth JSON (or empty) answer, with `no-store` (ADR-0781) |
| `OAuthTokenEndpoint.cpp` | `POST /_merovingian/oauth2/token` (`handle_oauth_token`): the authorization code grant, the refresh grant (ADR-0791 to ADR-0793) and the device code grant (ADR-0804) |
| `OAuthRevocation.cpp` | `POST /_merovingian/oauth2/revoke` (`handle_oauth_revoke`): ends the session of an access or refresh token as `/logout` does (ADR-0795) |
| `OAuthClientCredentials.cpp` | `oauth_client_credentials_refusal`: refuses a `client_secret` field or `Authorization: Basic` (only public clients exist) at the token and revocation endpoints |
| `OAuthAuthorization.cpp` | `GET` and `POST /_merovingian/oauth2/authorize` (`handle_oauth_authorize`): the authorisation request, the browser cookie, the login, registration and consent pages, and the redirect with a code or an error (ADR-0787 to ADR-0789); the legacy SSO hand-off (`handle_login_hand_off`, ADR-0802); the device grant's link page (`handle_oauth_link`) and its consent and answer (ADR-0806) |
| `OAuthClock.cpp` | `oauth_wall_clock_ms`: the wall-clock milliseconds every OAuth store and handler passes; `oauth_device_clock_ms`, the same plus `HomeserverRuntime::test_device_grant_clock_advance_ms`, which the device grant's stores are given |
| `OAuthDeviceAuthorization.cpp` | `POST /_merovingian/oauth2/device` (`handle_oauth_device_authorization`): the device grant's codes (ADR-0804) |
| `DeviceAuthorisationStore.cpp` | `DeviceAuthorisationStore` (`HomeserverRuntime::oauth_device_authorisations`): device authorisations, 10 minutes, under the hash of the device code with an index by the hash of the user code; 4096 in all and 8 per client address, never evicting a live entry; one browser attached at a time (ADR-0805, ADR-0806). Guarded by `runtime.mutex` |
| `AccountPresenceTracker.cpp` | `AccountPresenceTracker` (`HomeserverRuntime::presence_tracker`): each local account's devices' last `set_presence` ask (an `online` one holds the account online for 5 minutes, ADR-0875) and the 5 s window after a presence change (ADR-0876); 64 devices per account, 65,536 accounts (`max_accounts`; a unit test makes a tracker with a smaller cap to fill it, and only the integration scenario that proves the full table's 429 fills the server's tracker, once per case, with windows dated ahead), an account with an open window filed under its end and any other under its devices' staleness, so a prune visits only expired accounts and a full table evicts the closed account that goes stale soonest (`accounts_examined()` counts every account a prune re-files or removes, and every eviction); it fails closed only while every account has an open window, and never evicts one. Guarded by `runtime.mutex` |
| `UserCodeAttemptThrottle.cpp` | `UserCodeAttemptThrottle` (`HomeserverRuntime::oauth_user_code_attempts`): five wrong user codes per client address key in ten minutes, 8192 windows, failing closed at the cap (ADR-0805). Guarded by `runtime.mutex` |
| `AccountPage.cpp` | `GET` and `POST /_merovingian/account` (`handle_account_page`): the account pages' sign-in, overview, devices, device sign-out, password change, deactivation and cross-signing reset approval (ADR-0796 to ADR-0798) |
| `AccountSessionStore.cpp` | `AccountSessionStore` (`HomeserverRuntime::account_sessions`): account-page sessions, 15 minutes fixed, hashed secret, 4096 in all and 4 per user (the user's oldest goes), and the session's form token (ADR-0796). Guarded by `runtime.mutex` |
| `CrossSigningResetApprovals.cpp` | `CrossSigningResetApprovals` (`HomeserverRuntime::cross_signing_reset_approvals`): one approval per user, 10 minutes, taken by a replacing upload and restored unless the keys are stored (ADR-0797). Guarded by `runtime.mutex` |
| `OAuthPageResponse.cpp` | Module-internal helpers both page handlers share: `oauth_page_response`, `oauth_plain_page`, `oauth_error_page_response`, `request_target_query`, `single_request_header`, `request_secret_cookie`, `retry_after_seconds` |
| `RequestHeaders.cpp` | `request_header` (first value, case-insensitive name) and `request_header_values` (every value, for a check that refuses a repeated header) |
| `PendingAuthorisationStore.cpp` | `PendingAuthorisationStore` (`HomeserverRuntime::oauth_pending_authorisations`): OAuth 2.0 authorization requests in progress, 10 minutes, under a 32-byte identifier kept as a hash and bound to a browser token compared in constant time; 8192 in all and 16 per client address, never evicting a live entry (ADR-0782). Guarded by `runtime.mutex` |
| `AuthorizationCodeStore.cpp` | `AuthorizationCodeStore` (`HomeserverRuntime::oauth_codes`): authorization codes, 60 s, hashed, bound to client, redirect URI, PKCE challenge, user, device and scope; 8192, never evicted; a redeemed code is remembered until its expiry so a replay is told apart (ADR-0782). Guarded by `runtime.mutex` |
| `OAuthSecret.cpp`, `HashedSecretTable.hpp` | `make_oauth_secret` / `oauth_secret_hash` (32 random bytes, BLAKE2b) and the digest-indexed, constant-time, expiry-ordered table both stores keep their entries in |
| `LoginTokenStore.cpp` | `LoginTokenStore`: the in-memory, bounded, single-use login tokens `POST /login/get_token` mints (CS8, ADR-0548). Hash only, constant-time scan, never evicts; guarded by `runtime.mutex` |
| `SlidingSyncPosBinding.cpp` | `bind_sliding_sync_pos` / `unbind_sliding_sync_pos`: a sliding sync `pos` on the wire carries a keyed hash of a domain label, the user, the device and the position (the pagination token key), checked in constant time; one that does not unbind is `M_UNKNOWN_POS` (ADR-0866) |
| `SessionTable.cpp` | `SessionTable`: `LocalDatabase::sessions` with an index of token-hash digests, so `find_session` does not scan (ADR-0488), and an index by (user ID, device ID) behind `erase_device` (F-08), which a login on a held device and a refresh call after their database commit (ADR-0590); `rows_examined()` counts the sessions it visits |
| `DeferredPduRetry.cpp` | Retains federation PDUs that could not yet be placed (`deferred_pdus`) and retries them: `retry_deferred_pdus`, `DeferredPduRetryJob` (R03, ADR-0165). A retry holds no lock across `ingest_pdu_event`; `ingest_pdu_event` writes rows only after signature verification. The domains that sent them take turns, four at a time (ADR-0896) |
| `DeferredPduShares.cpp` | Which retained PDUs give way when a limit is reached (ADR-0896) |
| `PduRecoveryLedger.cpp` | For whom a recovery may run now, by what its domain has shown; in memory, bounded (ADR-0949) |
| `PduRecoveryPermit.cpp` | A place among the recoveries of missing PDU history, for the process; never waits; reports how the recovery ended (ADR-0949) |
| `PduRecoveryScope.cpp` | The time a request has left for its recoveries, for the calling thread (ADR-0949) |
| `WaitingKeyLookups.cpp` | Makes the lookups in `federation::RecoveryKeyQueue`, on the threads of `DeferredPduRetryJob`; never under `runtime.mutex` (ADR-0949) |
| `RedactionService.cpp` | Applies redactions (judge, overwrite the target's stored JSON, withhold unapplied redactions from clients) and checks a local client's redaction |
| `RemoteDeviceListScope.cpp` | `remote_users_sharing_a_room_with_local_users`: which remote users' device lists may be cached (ADR-0560), from two passes over the memberships |
| `StateContentCheck.cpp` | `state_content_refusal`: the `m.room.canonical_alias` and `m.room.encryption` content checks (F-19, ADR-0588). Called by `send_event_as_user` (so `PUT /state`, `PUT /send` and `POST /send` with a `state_key`) after the power check, and by `create_room` for `m.room.canonical_alias` entries of `initial_state`; never copy the checks into a route |
| `RoomPowerJudge.cpp` | A room's power judged by current state, read once: `may_send_state_event`, and `holds_room_power` (may ban or change the power levels), whose senders are exempt from the joint tip cap (ADR-0695) |
| `RoomPower.cpp` | `may_send_state_event()`: whether a user may send a state event of a type in a room's current state, judged as the auth rules judge it (CSAZ-12) |
| `SearchContextReader.cpp` | `SearchContextReader`: the events around the results of one `POST /search`, from one budget of rows and bytes, each event judged once (ADR-0922) |
| `RemoteAliasLookup.cpp` | `look_up_remote_alias`: the room and at most `join_max_candidates` servers of a remote directory's answer, for a join by alias; asked and parsed with `runtime.mutex` released, at most 1 MiB (ADR-0915) |
| `SearchRoomIndex.cpp` | `SearchRoomIndex`: the timelines of the rooms a `POST /search` page's matches are in, from one pass over the events, for `event_context` (F-31, ADR-0333) |
| `UserDirectorySearch.cpp` | `matching_directory_profiles`: the profiles `POST /user_directory/search` matches, deactivated accounts read in one pass (F-50, ADR-0334) |
| `PublicRoomSummaryCache.cpp` | What the directory shows of each room's state, kept while the room holds the same events (ADR-0981). Checked by `database::room_state_revision`, then by event ID and a digest of the JSON, so a writer that changes a stored event in place must use `replace_event_json`. The room summary and the space hierarchy read through it too. Its own leaf mutex guards it, for the threads of a federation worker |
| `PublicRooms.cpp` | The published room directory listing behind the client and federation `publicRooms` (ADR-0460): `public_rooms_response_json`, `public_rooms_scope`, `serve_federation_public_rooms`. Reads state by index, and bounds a page in rooms, bytes and the state bytes it is made from (`max_public_rooms_page_state_bytes`, ADR-0976; a text that an entry reads is in `entry_fields`), and a filtered or searched request in the bytes of state it parses (`max_public_rooms_examined_bytes`, ADR-0724). Both budgets also count JSON values (`max_public_rooms_parsed_values`, ADR-0981). Read state only through `PublicRoomSummaryCache` |
| `RoomResidency.cpp` | `room_state_is_current()`: whether held room state is current, i.e. the create event is stored and a user of this server is joined (ADR-0301) |
| `InvitePermission.cpp` | `invite_permission_blocks`: whether a local user's `m.invite_permission_config` says `default_action: "block"` (SS7, ADR-0552). Read through the account-data index. Enforced in `invite_handler` (main, before signing), `invite_user`, `send_event_as_user` (state PUT invite, local invitee) and createRoom; `M_INVITE_BLOCKED` travels in `OperationResult::errcode`. A remote server's block (`RemoteInviteResult::errcode`) is a refusal: never queue it. `/sync` and sliding sync withhold every stored invite while the user blocks (one check per request, never per invite) |
| `SendJoinPlanCache.cpp` | `SendJoinPlanCache`: the synchronised, bounded cache of the room-wide part of send_join answers and of the membership before a stored join (ADR-0624). Its own mutex, taken with `runtime.mutex` held; its callbacks never take `runtime.mutex` |
| `SendJoinAnswerAuthorization.cpp` | `authorize_send_join_answer`: the auth rules over a resident's `send_join` answer, in dependency order, from the answer's own events, with `runtime.mutex` released (F-45, ADR-0369) |
| `RestrictedJoin.cpp` | `decide_restricted_join()`: as the resident, whether a user meets a restricted room's allow conditions and which local user authorises the join (R04, ADR-0185) |
| `RemoteTimestampEvent.cpp` | Asking other servers for `GET /rooms/{roomId}/timestamp_to_event` (ADR-0299): `timestamp_to_event_candidate_servers`, `parse_timestamp_to_event_answer`, `timestamp_is_closer`, `acquire_closer_timestamp_event` (the loop over at most 3 servers; releases `runtime.mutex` for each exchange and for the verified fetch, `fetch_remote_event_into_store` in `LocalHttpRouter.cpp`) |
| `SpaceHierarchy.cpp` | `GET /_matrix/client/v1/rooms/{roomId}/hierarchy` (a child room this server holds no state for is asked for over federation, see "Client requests that call another server") and the answer to `GET /_matrix/federation/v1/hierarchy/{roomId}`, judged for the authenticated requesting server; also `handle_client_room_summary` (`GET /_matrix/client/v1/room_summary/{roomIdOrAlias}`; a room held locally is answered from local state, one not held is asked for from the `via` servers over federation `GET /hierarchy`, ADR-0556; a request with no token is answered before the auth gate in `ClientServerRuntime.cpp` and may see only a public, knock or world-readable room). Every state event is charged to one `ReadBudget` before it is parsed, and the answer is put together from JSON text (ADR-0902) |
| `DefaultPushRuleset.cpp` | The server-default push ruleset (`homeserver::default_push_ruleset`) |
| `StoredPushRules.cpp` | `load_user_push_rules` / `load_push_ruleset`: a user's push rules from their `m.push_rules` account data over the defaults (ADR-0204) |
| `PushRoomFacts.cpp` | `push_room_facts`, `room_member_display_name`, `push_evaluation_context`: the evaluation context push delivery and unread counting share |
| `PushBadgeCount.cpp` | `count_push_badge`: the Push Gateway `counts.unread` from one walk of the events, newest first in stream order, that stops once every room is settled, at most 10000 rows (ADR-0207) and 2 MiB of event JSON (ADR-0904) |
| `PushRuleUnreadClassifier.cpp` | `PushRuleUnreadClassifier`: counts unread events by the user's push rules, from the start of their current join (R15, ADR-0205) |
| `PresenceService.cpp` | Presence (CS API "Presence", SS API `m.presence`): `read_presence` (GET), `apply_sync_presence` (the `/sync` `set_presence` parameter), `build_sync_presence_events` (`presence.events`), `accept_inbound_presence` (the EDU sink's presence case) and `record_presence`, the one place a presence row is stored. `expire_idle_presence` (the idle sweep, ADR-0492). `presence_limit_clock_ms`, the clock of `AccountPresenceTracker`. `presence.enabled=false` turns every entry point into a no-op. Sending the EDU stays in `ClientServerRuntime.cpp` (`broadcast_presence_edu`), beside the other outbound EDUs |
| `PushDispatch.cpp` | `dispatch_push_batches`: the delivery slots of an event's push batches, the line of those that wait, and the tasks that send them (ADR-0140, ADR-0634, ADR-0978) |
| `PushRecipientRulesCache.cpp` | The parsed push rules and ignore lists of recipients, kept by the revision of their account data, within the event's `PushFanoutBudget` (ADR-0979) |
| `ToDeviceDeliveryBudget.cpp` | Counts the to-device deliveries of each sender in a minute (ADR-0961) |
| `AnnouncedDeviceChanges.cpp` | The device keys, signatures and names of local users that were announced last (ADR-0962) |
| `PushRetry.cpp` | `attempt_push_delivery` (every push attempt: circuit breaker, rejected pushkeys, scheduling retries) and `PushRetryJob`, the one thread that sends retries (R14, ADR-0206); a run is bounded by a time budget, takes retries one recipient at a time in turn and sends with a shorter timeout (ADR-0410), and a slow answer counts against the gateway's circuit (ADR-0409) |
| `PasswordReset.cpp` | Password reset by email (ADR-0481): `make_password_reset_token` (8 characters, 40 bits), `normalize_password_reset_token`, `send_password_reset_email` (a background task parked in `orphan_futures_`, at most 8 in flight, no lock held while it sends). The endpoints are in `ClientServerRuntime.cpp` before the auth gate; `reset_local_user_password` is in `AuthService.cpp` |
| `PasswordResetAddress.cpp` | `PasswordResetAddress`: the reset mails of one address in the last day, their pace, and the judging of a typed code (ADR-0973). Guarded by `runtime.mutex` |
| `PasswordResetSid.cpp` | The `sid` of a password reset: time, nonce and keyed address hash under a MAC, so a session the pool dropped is known again (ADR-0973) |
| `ClientServerRuntime.cpp` (MatrixRTC) | `GET /_matrix/client/v1/rtc/transports` and `GET /_matrix/client/unstable/org.matrix.msc4143/rtc/transports` advertise `server.rtc.livekit.service_url` as `{"type":"livekit","livekit_service_url":...}` (`livekit_transport_json`): `transports` and `[]` when none on the stable path, `rtc_transports` and `{}` on the unstable one; both flags `org.matrix.msc4143` and `org.matrix.msc4143.stable` are always in `/versions`, and the well-known document gains `org.matrix.msc4143.rtc_foci` only with a URL (ADR-0822). With the built-in token service instead (`server.rtc.livekit.url`, ADR-0829) they list `{"type":"livekit","url":...}` (`livekit_sfu_transport_json`), the stable path `m.livekit` after it, and `org.matrix.msc4195` and `.stable` are true; `rtc_foci` stays for the external service only. `voip/turnServer` returns `server.turn.server` or, when that is empty, each `server.turn.uris` entry in order (ADR-0821) |
| `LiveKitTokenService.cpp` | `POST /_matrix/client/{v1,unstable/io.element.msc4195}/rtc/livekit/get_token` (`issue_client_livekit_token`, ADR-0829): reads the body strictly, compares `url` with `server.rtc.livekit.url` byte for byte, requires the caller's `memberships` row to say `join` (an unknown room is the same 403), reads the API secret per request, signs through `crypto/LiveKitToken` only, and creates the LiveKit room first under an ADR-0079 slot, one deadline and `RuntimeLockRelease{guard}`. Logs under `livekit` with `user_id` and `room_id` only: never the token, the secret, the slot or the member ID |
| `LiveKitRoomService.cpp` | Every call to LiveKit's room service (ADR-0830): `livekit_create_room_request` and `livekit_get_participant_request` build the Twirp request to `server.rtc.livekit.api_url` only, each with its own 60-second token (`roomCreate` only; `roomAdmin` over the one room); `perform_livekit_request` resolves with the operator-trusted lookup, pins, and reads at most 16 KiB. `HomeserverRuntime::test_livekit_perform` replaces the network in tests. A new call is a row in ADR-0830 and a typed signer |
| `LiveKitDelegations.cpp` | MSC4195's delegated delayed leave and LiveKit's webhook: `delegate_livekit_delayed_leave` (`POST .../rtc/livekit/delegate_delayed_leave`, ADR-0832: the caller's own scheduled event in a room they are joined to, delay at least 5 min, 20 per user; stores the row, makes no network call), `run_livekit_delegations` (the `livekit-delegations` `PeriodicJob`: drops rows that can no longer be acted on, asks `GetParticipant` about at most 16 due ones with `runtime.mutex` free, then restarts or sends through `manage_delayed_event` only; an unknown answer changes nothing) and `receive_livekit_webhook` (`POST /_merovingian/livekit/webhook`, ADR-0833, before the access-token gate: authenticated as LiveKit signs it, and an authentic event only sets a recorded delegation's next check to now). Never let a webhook restart or send an event. Progress (`livekit_delegation_progress`) and seen webhook IDs are in memory, guarded by `runtime.mutex` |
| `LiveKitRequestFields.cpp` | Module-internal: the request-body readers and refusal shared by `LiveKitTokenService.cpp` and `LiveKitDelegations.cpp` (`read_livekit_call_members`, `read_livekit_string`, `livekit_member_of`, `livekit_refusal`). Not public API |
| `LiveKitNames.cpp` | `livekit_room_name` and `livekit_participant_identity`: MSC4195's `base64nopad(SHA-256(canonical JSON [a, b]))`, with the legacy slot `m.call#ROOM` hashed as `m.call#room` (ADR-0829). Never send a Matrix ID or room ID to LiveKit any other way |
| `TurnCredentials.cpp` | `make_turn_credentials`: the coturn REST API username and password for `GET /voip/turnServer` (ADR-0480). The route logs through `log_turn_diagnostic` in `ClientServerRuntime.cpp`, under the `turn` module, never `client_server` (ADR-0871). No field carries credential text, never the username, the password or the secret: `user_id` on every line, `credential`, `ttl_seconds` and `uri_count` on `turn.credentials_issued`, and a fixed `reason` on `turn.credentials_unavailable` |
| `EmailPush.cpp` | Kind `"email"` pushers (ADR-0219, ADR-0220): `owned_email_pusher_address` (the pushkey must be the account's own email 3PID), `remove_email_pushers_for_address`, and `EmailPushJob`, the one thread that sends due digests through `send_due_email_notifications`. It re-reads the pusher, the 3PID, the account and the badge count under `runtime.mutex` (one hold, one `PushBadgeBudget`: rows, bytes and glob steps bounded together, ADR-0722, ADR-0904; a count of 0 drops the email only when it reached the first notification the email is about, ADR-0943), then sends with the mutex released |
| `RuntimeSigningKeyStore.cpp` | Production `SigningKeyStore` over the persisted server signing-key rows |
| `FederationProxy.cpp` | Forwards inbound federation requests to the out-of-process federation worker over encrypted IPC; `GET /_matrix/key/v2/server` stays local. A room whose reload failed is served by main, and so are its reads while a reload is pending (`federation_room_request_served_by_main`, ADR-0748); so is every request for a room the worker has never loaded (`RoomSyncStatus::held`, ADR-0756), and a `/send` is checked for every room it names (`federation_request_room_ids`), each on the copy held by the shard it is sent to (`room_sync_status(shard, room)`). Every shard reloads every changed room (ADR-0758). Main serves a request only for the selected shard's copy of a room it names (failed, pending read, or never loaded); never route a request to main because its rooms belong to different shards, which a remote server chooses (ADR-0131) |
| `FederationRequestRouting.cpp` | Extracts the room ID from an inbound federation request for worker shard routing |
| `WorkerPool.cpp` | Federation worker shard selection (FNV-1a of the room ID) and the main-process side of worker IPC. `notify_room_changed` tells every shard and room-sync status is kept per shard (ADR-0758) |
| `WorkerSnapshotService.cpp` | Main's answers to a federation worker's store requests (room list, room snapshot pages, public server keys; ADR-0733). A room is read only under a permit main issued on that channel, consumed once (ADR-0735); no lock and never `runtime.mutex` across a read. It reads through `database::SnapshotReaderPool`, whose readers `WorkerPool` opens before `cap_enter` (ADR-0739) |
| `WorkerSupervisor.cpp` | Spawns and monitors the federation worker child; restarts it with exponential back-off, whether it exited or its main-side channel failed while it ran (it kills a live worker whose channel is unhealthy, ADR-0323) |
| `MinimalWorkerEnv.cpp` | Minimal environment allowlist for the worker child (ADR-0042) |
| `TestOnlyProcessHardening.cpp` | `test_only_leave_process_unhardened` / `process_left_unhardened_for_tests`, and `server_start_refused_for_unhardened_process` (the server's refusal, logged at CRITICAL): the process-wide switch that makes `start_runtime()` skip the runtime hardening plan (CASA 6.2.1, ADR-0884). Only `tests/support/UnhardenedTestProcess.cpp` sets it; never call it from `src/`, never read the environment for it, and keep `run_server`'s call to the refusal first in `main.cpp` |
| `Tls.cpp` | TLS connection setup, certificate loading, non-blocking read/write retry loop (ADR-0054) |
| `LocalSmokeFlow.cpp` | In-process register → login → room → message flow exercised by the vertical-slice integration test |

## An escaped exception is answered at the dispatch boundary (ADR-0803)

`handle_client_server_request` catches `std::overflow_error` (the sync stream counter) and then anything else, which it
answers `500 M_UNKNOWN` (`internal server error`) and logs as `request.exception` with the method, `normalized_target`
and `core::current_exception_type_name()`. Never log `what()` of a request's exception, and never add a catch-all in a
handler or a transport call site in its place: handlers still return errors as values, and this is the backstop.
`HomeserverRuntime::test_client_request_hook` is the test seam that makes a request throw.
A request `request_serves_page` names (the authorisation, device link and account pages, and the SSO redirects while
they hand off) gets a fixed HTML error page instead (`oauth_error_page_response`, ADR-0810); a new page route must be
added there too.

## Architecture boundaries

```
Real HTTP client
    ↓ (raw bytes + headers)
handle_client_server_request()   ← ClientServerRuntime.cpp
    ↓ (internal pipe format: declared_mime|sniffed_mime|scanner_clean|bytes for media)
handle_local_http_request()      ← LocalHttpRouter.cpp
    ↓
Media / Auth / Sync / Room services
```

**Never** call `handle_local_http_request()` with a real client body. The internal format
is `declared_mime|sniffed_mime|scanner_clean|bytes` — the pipe-delimited wrapper is built by
`ClientServerRuntime.cpp` before the call.

## Rewritten request targets

`ClientServerRuntime.cpp` answers some routes by building a second target for `LocalHttpRouter.cpp`, which decodes it
again. Encode every value that goes into one with `core::percent_encode_path_component`, a room ID that this server
already knows included: another server may have chosen it. `join_room` refuses a locked or suspended user itself, so
that no target can carry a join past the account gate.

## Adding a new client-server endpoint

1. Add the route match in `ClientServerRuntime.cpp` (find the block matching the path prefix)
2. Build the response using `dispatch_resp()` or `dispatch_err()`
3. Add a conformance test in `tests/conformance/test_client_server_conformance.cpp`
4. Add a request-level test in `tests/integration/test_client_server_endpoints_flow.cpp`
   (tests that drive `handle_client_server_request` belong in `tests/integration/`, not `tests/unit/`)
5. Update `docs/matrix-v1.19-client-server-api.md` with the new endpoint
6. Make `normalized_target()` in `ClientServerRuntime.cpp` recognise the path. A path with
   a variable component (an ID, type or key) needs a template and a row in the HTTP-3
   scenario "gives every implemented dynamic client route its own coalesced bucket"
   in `tests/integration/test_security_audit_http_3_flow.cpp` (ADR-0092); a fixed path needs an
   entry in `static_routes` (an operator route under `/_merovingian/admin/` goes in the table
   `observability::admin_routes()` instead, see "Adding an operator route" below) and a row in `client_static_route_allow` listing EVERY
   method it serves (a method missing there is answered `405 M_UNRECOGNIZED`
   before authentication). A path the matcher cannot place is answered
   `404 M_UNRECOGNIZED` before authentication (`client_route_is_known`, ADR-0230), so
   a route missing there is unreachable for every caller

## OAuth 2.0 API (ADR-0812, ADR-0773)

`GET /_matrix/client/v1/auth_metadata` and its MSC2965 unstable path are answered in `ClientServerRuntime.cpp` before
authentication: `404 M_UNRECOGNIZED` while `server.oauth.enabled` is false, otherwise `oauth::server_metadata`. Every
absolute OAuth address a handler writes comes from `oauth::OAuthBaseUrl` read from `server.public_baseurl`, with a path
constant from `oauth/OAuthPaths.hpp`; never join the base URL and a path here. The two paths stay in the generic
rate-limit tier (ADR-0775); the other OAuth endpoints take `auth_sensitive`.

The authorisation pages are `handle_oauth_authorize` (`OAuthAuthorization.cpp`); `ClientServerRuntime.cpp` holds only
the route match. They build on these; use them, never a copy:

- `verify_password_login` and `create_local_account` (`AuthService.cpp`, ADR-0783) are the only password check and the
  only session-less account creation. The page passes `rate_limit_client_key` as the client source and client key.
- `PendingAuthorisationStore` and `AuthorizationCodeStore` (ADR-0782) are the only places an authorisation in progress
  or a code is kept. Pass `oauth_wall_clock_ms()`; never evict, never keep a secret unhashed.
- A page response sets `LocalHttpResponse::page` and carries `oauth::page_headers()`; the boundary then adds no CORS
  header and `wrap()` leaves it alone (ADR-0785). A form post is refused unless `oauth::form_post_origin_is_accepted`
  accepts its `Origin` and `Sec-Fetch-Site` (ADR-0784).
- Never log a target's query by hand: `sanitized_http_target` drops the whole query under `/_merovingian/oauth2` and
  `/_merovingian/account` (ADR-0786).

Rules for the authorisation pages:

- **Nothing is redirected before the client and its redirect URI are validated.** A failure of either is a 400 page;
  every later refusal goes to the matched URI, whose text is the one the request sent.
- **A pending authorisation is found with the `pending` field and the `__Host-mv-oauth` cookie together** (ADR-0788).
  Read `Origin`, `Sec-Fetch-Site` and `Cookie` with `request_header_values`; a header sent twice counts as absent.
- **`verify_password_login` and `create_local_account` release `runtime.mutex`.** Nothing read before them is trusted
  after: `record_user` finds the entry again, and `approve` consumes it and judges the account again with
  `account_sign_in_gate`.
- **A sign-in carries the credential stamp of its password check** (ADR-0807). `record_user` stores
  `user_credential_stamp` (`AuthService.cpp`, the only place it is computed); it travels in `AuthorizationGrant` and the
  device authorisation's approval, and `approve` and the token endpoint's code and device-code grants call
  `user_credential_stamp_matches` after `account_sign_in_gate`. A new step that acts on an earlier password check
  compares it too. Never log it, and never put the password hash itself in a store.
- **No browser session is kept** (ADR-0787): every authorisation asks for the password, and `prompt=none` is
  `login_required`.
- **An approval leaves one authorization code and nothing else**: no device, token or `oauth_sessions` row; the token
  endpoint creates those.
- Log under `oauth` with `client_id`, `application_type`, `error`, `user_id` and `device_id` only. Granted, and denied
  after a sign-in, are durable audit rows.
The token and revocation endpoints are `handle_oauth_token` and `handle_oauth_revoke`, answered before the authentication
gate; `ClientServerRuntime.cpp` holds only the route matches. Rules:

- **A grant is one transaction** (`grant_oauth_session` and `database::store_oauth_grant`, ADR-0792): the device, the
  deletion of the device's earlier credentials and OAuth row, both tokens, the `oauth_sessions` row and the audit row.
  Then `remember_signed_in_device` adds the device to the runtime's list as `POST /login` does; never add a write after
  the commit that a failure could leave behind.
- **The code grant's checks are in order**: client and grant type, verifier shape, redeem (a spent code whatever
  follows), then client, redirect URI byte for byte and PKCE, then `account_sign_in_gate`, the credential stamp and the
  device checks. A
  replayed code ends only the session that code produced (`AuthorizationCodeStore::record_issued_session`, matched on
  client and `created_at_ms`), recorded at the redemption's instant before the grant commits, so nothing that can fail
  follows the commit.
- **The refresh grant heals the runtime's device list with the device row's stored display name**, never the device
  ID: `stored_device_display_name` (`StoredDeviceDisplayName.cpp`), which `POST /refresh` calls too.
- **A session ends through `end_device_session_and_announce`** (`ClientDeviceSessions.hpp`), shared with `POST /logout`:
  revocation, a replayed code, any new path that ends a session.
- **A UIA endpoint calls `oauth_session_uia_refusal` first** (ADR-0794): `GET`/`POST /login/get_token`,
  `POST /account/password`, `/account/deactivate`, `/account/3pid/add`, `DELETE /devices/{deviceId}`,
  `POST /delete_devices`, and `POST /keys/device_signing/upload` when the upload is not UIA-exempt, which then offers
  the `m.oauth` stage instead of the 403 (ADR-0797). An application service's masquerade token is never refused.
- Never log a code, a verifier, a token or the body; log `client_id`, `grant_type`, `error`, `user_id`, `device_id`.
  A refusal logs `client_id` only once `find_registered_oauth_client` found it, in the token and the device
  authorization endpoints: before then it is text of the caller's choosing.

The account pages are `handle_account_page` (`AccountPage.cpp`); `ClientServerRuntime.cpp` holds only the route match.
Rules (ADR-0796 to ADR-0798):

- **A form post is checked in order**: `form_post_origin_is_accepted` (403, before the body is read), the content
  type, the form; then, for anything but `sign_in`, the cookie's live session (`AccountSessionStore::find`, then
  `account_sign_in_gate`) and the session's form token (`form_token_matches`). Never act on a post before all of these.
- **Each action calls the client API's function, never a copy**: `delete_device_and_announce` (shared with
  `DELETE /devices/{deviceId}`), `deactivate_user_account` then `finish_account_deactivation` (shared with
  `POST /account/deactivate`), `change_password_on_account_page` (the email reset's core,
  `replace_password_without_device`). A new page action finds or factors out the client API's core first.
- **`verify_password_login` releases `runtime.mutex`**: after it, find the session again (`still_signed_in`) before
  acting.
- **Every password change, reset and deactivation calls `end_account_page_access`** (`AuthService.cpp`), which ends the
  user's account-page sessions and withdraws a reset approval. A new path that changes a password or closes an account
  does too.
- **A device the user does not hold is the same 404 page**, whether unknown or another user's.
- **The `m.oauth` stage** (`oauth_cross_signing_reset_stage` in `ClientServerRuntime.cpp`) is offered only to an OAuth
  session's replacing upload; a legacy session keeps `m.login.password` and never touches an approval. The approval is
  taken into a `TakenResetApproval`, which restores it on every way out; `spend()` only after `store_key_api_payload`
  succeeds. A password stage from an OAuth session is answered with the challenge and never checked. A retry with no
  `auth` or no `session` completes the stage when an approval is live (clients poll that way); a `session` this server
  did not issue for this does not. The challenge names `live_uia_session` before issuing one, so polling never costs a
  session per request (ADR-0799); keep both when changing the stage. The challenge URL carries the requesting device,
  and the reset page binds the approval to it only when it is one of the user's OAuth devices
  (`reset_requesting_device`); a bound approval is taken only by that device's upload and restored bound (ADR-0809).
  Never show or bind a `device_id` that check refuses.
- Log `user_id` only (`account.page.*`); never a password, the cookie, a form token or the query.

The legacy API switch (`server.oauth.legacy_api_enabled`, ADR-0801) is decided by `legacy_auth_refusal`
(`LegacyAuthPolicy.cpp`) alone. `GET /login`, `POST /login`, `POST /register`, both SSO redirects and
`POST /login/get_token` (and its capability) ask it, through `legacy_auth_refused`, before they judge credentials or
create anything. A new route that lists the legacy logins or issues a user a session asks it too; never test the key
in a route. A session already issued, `/refresh`, `/logout` and UIA are not uses and are never gated.

With both APIs on, the SSO redirects call `handle_login_hand_off` (`OAuthAuthorization.cpp`, ADR-0802). It starts a
`PendingAuthorisation` of kind `login_token_hand_off` through the same `start_sign_in` as `/authorize`; only the
consent page, `approve` and `deny` branch on the kind. A hand-off never redirects before the user confirmed, reads its
`redirectUrl` again with `oauth::hand_off_redirect_target` at every step, and mints only into `rt.login_tokens`.

The device authorization grant (ADR-0804 to ADR-0806) is `handle_oauth_device_authorization`, `handle_oauth_link` and
the token endpoint's `device_code_grant`; `ClientServerRuntime.cpp` holds only the route matches, which answer 404
unless `server.oauth.enabled` and `server.oauth.device_grant_enabled` are both true. Rules:

- **`DeviceAuthorisationStore` is the only place a device authorisation is kept, `UserCodeAttemptThrottle` the only
  count of wrong user codes.** Pass `oauth_device_clock_ms`; never `oauth_wall_clock_ms` to either, or the tests' clock
  and the server's disagree. Never evict a live entry, never keep a device code unhashed.
- **The link page's post is checked in order**: `form_post_origin_is_accepted` (403, before the body is read), the
  content type and form, the cookie (missing: the form again with a cookie, not counted), the throttle (429 before any
  lookup), then the code. A code that does not read and a code no live pending entry has are the same 400 page and both
  count. Never look a code up for a blocked address, and never tell a wrong code from an expired or answered one.
- **One browser at a time** (ADR-0806): `attach` on the right code, `renew` when the user signs in, `decide` only with
  the attachment the pending entry carries; `release` whenever the sign-in ends without an answer (a failed start, a
  refused account). A device sign-in is a `PendingAuthorisation` of kind `device_authorization` and goes through
  `start_sign_in` and the `/authorize` form posts; only the consent page, `approve` and `deny` branch on the kind.
- **A device sign-in never creates an account**: `register` and `show_register` are 403, and the login page offers no
  registration.
- **The consent page's warning is the first thing on it**, before the code and the client. Do not move it below them.
- **A redeemed device code is `expired_token`**: the store removes an approved entry when the poll takes it. The
  approval is judged again with `account_sign_in_gate` and its credential stamp, and written with
  `grant_oauth_session`, never another path.
- `authorization_pending` is never logged (a device polls every five seconds). Log `client_id`, `user_id`, `device_id`
  and, for the throttle, `client_key`; never a device code, a user code, the cookie or the query.

`POST /_merovingian/oauth2/register` is `register_oauth_client` (`OAuthClientRegistration.cpp`), answered before the
authentication gate, and also from the general body cap so an oversized body is an OAuth 400 (ADR-0781). Rules:

- Every OAuth answer is built by `oauth_json_response` or `oauth_error_response` (`OAuthJsonResponse.cpp`):
  `application/json`, `Cache-Control: no-store`, `{"error", "error_description"}`. Never build OAuth JSON by hand.
- The client ID is `oauth_client_id_of` (keyed hash of `canonical_bytes()`, ADR-0779); never mint one another way.
  Its key is derived per registration (`crypto::derive_oauth_client_id_key_from_file`) and dropped on return; never
  cache it or add it to `TokenHmacKeys`: a locked page held for the life of the process, even with OAuth off, spent the
  FreeBSD `RLIMIT_MEMLOCK` budget and cost the server its registration token (ADR-0779, amended 2026-11-16). A key
  that cannot be derived is the 500 `server_error` "cannot issue client IDs", logged as `oauth.client.id_key_unavailable`.
- At `ClientApiLimits::max_oauth_clients` a new client evicts at most `max_oauth_client_evictions_per_registration`
  idle clients, never one with a session or one `oauth_client_has_pending_authorisation` names, else 503 with nothing
  stored (ADR-0780). A repeat registration is never refused by the cap.
- Log `client_id`, `application_type` and the `client_uri` host only; never the body.
- Read a client back with `find_registered_oauth_client`, which re-validates the stored metadata.

## Password reset by email (ADR-0481)

`POST /account/password/email/requestToken`, the submit step and `POST /account/password` with `m.login.email.identity`
and no access token are answered before the authentication gate. Rules for changing them:

- **Answer every well-formed requestToken alike.** Never `M_THREEPID_NOT_FOUND`, never a different status or body
  shape for an address with an account. The SMTP exchange is a background task for that reason; do not make it inline.
  Drawing a code, building the message and starting the task do run only for an address with an account (a small local
  difference, bounded by the rate limit); do not add more work there.
- **What an address was mailed is in its `PasswordResetAddress` (`ClientServerRuntime::password_reset_addresses`,
  ADR-0973), never in a session.** It paces the mails (`may_mail`: a minute apart, five before the 4-hour spacing,
  three for one client, `password_reset_address_daily_cap` (10) a day) and judges a typed code (`accept`) against every
  code of the last 15 minutes, whichever session asked for it. Nothing a caller does to a session may take a code away.
  Wrong guesses are capped with the code, for each client and in all; over a cap the answer is that to a wrong code.
  Add a mail with `add`, never to `mails`: a mail that never left the server (`PasswordResetMail::never_left`) takes no
  place, but its wrong guesses go to the next one.
- **A send that throws counts (ADR-0996).** `send_smtp_message` can throw after the relay was handed the message (it
  allocates when it builds the outcome), so the task's handler logs `password_reset.mail_failed` (best effort: a
  failure to log is swallowed) and never sets `never_left`: only an outcome that says `message_offered == false` may.
  `HomeserverRuntime::test_password_reset_send_hook` makes a send throw.
- **`password_may_be_reset` decides whether a password may be set without a session**: not for a locked account.
- **The reset pool never refuses.** `admit_password_reset_session` drops the oldest open session of a client at its cap,
  or of a full pool, and `find_or_restore_password_reset_session` makes it again from its `sid` (`PasswordResetSid.cpp`,
  a MAC under the pagination token key). Every step that a caller can see, the reset of the tries by a higher
  `send_attempt` included, must be the same for an address without an account.
- **Reset sends are counted by `password_reset_sends_in_flight_`, never by `orphan_futures_.size()`**, which holds
  unrelated background tasks. The permit releases the slot on every exit path.
- **Completion re-checks that `account_threepids` still binds the address to the session's user**; otherwise it spends
  the session and answers `M_SESSION_NOT_VALIDATED`.
- **Only an address on the account counts (ADR-0584).** A row with `added_at_ms` zero records a bind at an identity
  server, which takes nothing but an access token. The request and completion steps, `GET /account/3pid`,
  `owned_email_pusher_address` and `threepid_in_use` all ask `is_account_threepid`; a new reader of the table does too.
- **A session exists for an unknown address too**, but no `PasswordResetAddress`. The submit step compares against a
  fixed dummy then, so it does the same work and gives the same `M_TOKEN_INCORRECT`.
- **Constant-time comparison** (`crypto::constant_time_equal_variable_length`) is used for the code and for the
  `client_secret`. The `sid` is looked up with a plain comparison: it is sent to the client and useless without the
  secret. A session takes five wrong codes (`password_reset_max_token_attempts`) and is then over; its code is not.
- A session is spent only by a successful reset (or when its address has left the account), never by a refusal such as a
  weak password. A spent session stays, marked, until it ages out: without it the `sid` would open the session again.
- The code is never logged and never put in a response; `PasswordResetAddress` wipes it when it is used, or at the first
  reset request after it expired.
- The unauthenticated form of `POST /account/password` is served only with no access token and only when
  `server.email.smtp_url` is set; otherwise the request reaches the authenticated handler and its `M_MISSING_TOKEN`.

## The health probe (ADR-0479)

`GET /_merovingian/health` is answered in `HttpServer.cpp` before `route_request`, from `ctx.dispatcher->running()`. It
must never take `runtime.mutex` or any other lock, never read the database and never put anything in the body.
## Adding an operator route (`/_merovingian/admin/...`, ADR-0504)

The table `observability::admin_routes()` is the only list of operator routes. A route is:

1. a row in `admin_routes()` (method, template with `{name}` for one segment) and a value of `AdminOperation`;
2. a branch in `handle_local_http_request` that asks `is_admin_operation(AdminOperation::...)`, never compares a path.
   Call `admin_auth_denied` (401 missing or invalid token, 403 not an administrator) first, before any lookup of what
   the request names, so a non-administrator learns nothing about it. `require_admin` also answers 403 to an
   administrator whose account is locked or suspended: these routes are dispatched ahead of the general user-token
   gate, so nothing else judges that standing;
   The 403 of `admin_auth_denied` also covers `AdminAuthResult::Denial::second_factor_required` (`admin second factor
   required`): the administrator's token has not stepped up. The one exception is `POST /_merovingian/admin/mfa`: it
   judges identity with `require_admin_identity` (no step-up), because it is the route that grants the step-up. No other
   route calls `require_admin_identity`;
3. no change to `normalized_target`: it files the request under the row's template (`match_admin_path`), and an
   unmatched path under `/_matrix/client/{unmatched}`. `handle_client_server_request` answers 404 `route not found` to a
   path or method the table does not declare. The `[g5]` walk in `tests/integration/test_operator_admin_flow.cpp` calls
   every declared route as an administrator and fails if one is answered as a route that does not exist.

Operator routes are served only on the admin listener (`listeners.admin`, `HttpDispatchMode::admin`, ADR-0887).
`handle_client_server_request` answers 404 `route not found` to `/_merovingian/admin/*` unless
`ClientServerDispatchOptions::admin_listener` is set, and answers 404 to every other path, and to OPTIONS (no CORS
preflight), when it is set. Both are answered before the rate limiter, as a CORS preflight is on the client listener; an
undeclared operator path or method is rate limited first, so invented paths spend the admin allowance. Operator
responses carry no CORS header: `handle_client_server_request` removes every `Access-Control-*` header and
`Vary: Origin` from each admin-listener answer (`remove_cors_headers`), so do not add a per-route or per-path check for
it, and do not bypass that function on the admin listener. A scrape token (`scrape_auth_denied` in
`LocalHttpRouter.cpp`) is accepted only for `GET /_merovingian/admin/health`, `/metrics` and `/media/metrics`; a new
route never accepts it.

The operator surface answers errors with a plain-text line and results with JSON (`OperatorReply`, no Matrix `errcode`).
Put the logic in `OperatorAdmin.cpp`, taking `HomeserverRuntime&`: it runs under `runtime.mutex` and must not make a
blocking network call. The account actions share their writes with the client API (`set_local_user_moderation`,
`deactivate_user_account`), and the review route shares `apply_admin_review` with the client route. There is no route that
stops the server (ADR-0505); do not add one.

## Routes match the path, not the target (ADR-0420)

`req.target` still holds the query string. Compare a route with `request_path` (defined once, before the body-size gate;
`target_path(req.target)` outside the dispatcher), never `req.target ==`, so `POST /register?kind=user` and an
appservice's `GET /joined_rooms?user_id=` reach their handlers. `tests/conformance/test_route_query_conformance.cpp`
lists every route that used to compare the whole target; a new fixed route goes in its table.
`POST /register` reads `kind`: `user` (the default) registers, `guest` is `403 M_FORBIDDEN` (no guest accounts), any other
value `400 M_INVALID_PARAM`.

## Key uploads are judged whole, then written in one transaction

`POST /keys/device_signing/upload` goes through `cross_signing_upload_refusal` before anything is stored: each key is an
object whose `user_id` is the authenticated user (403 otherwise), whose `usage` holds its slot's usage, and whose `keys`
has exactly one `ed25519:<key>` property whose value is that 32-byte key (400 `M_BAD_JSON`); a self-signing or user-signing
key is verified against the accompanying master key or the held one (`400 M_MISSING_PARAM` with none, `400
M_INVALID_SIGNATURE` for a missing or wrong signature, ADR-0421). The three keys are then written by
`database::store_cross_signing_keys` in one transaction, so a failed write leaves the previous set. `PUT /room_keys/keys` is
refused whole (`room_key_batch_refusal`, 400 `M_BAD_JSON`) for a missing or non-object `rooms`, room, `sessions` or
session, and so is the `PUT` of one room for a missing or non-object `sessions`. Each writes its sessions with
`database::store_key_backup_sessions` in one transaction; a failed write is a 500, never a 200 with an etag. Do not skip a
malformed entry or ignore a write result.

A handler reads its body once and gives that tree to every check and to the store step (`handle_put_key_backup_sessions`,
`handle_upload_signatures`, `handle_key_query`, `handle_key_claim`). Never parse the body again in a check: one parse can be
refused for want of memory and the next succeed (ADR-0910), and a check that saw nothing lets everything through.
`parsed_json_object` and `json_embed_raw` throw in that case, and the dispatcher answers 429; around a call that does not
tell why it found nothing, use `require_no_parse_refusal_since`. Do so before anything is stored, sent or acknowledged.

The upload asks for User-Interactive Authentication only when it changes a held key (spec v1.11 "Cross-signing", ADR-0794):
`cross_signing_upload_is_uia_exempt` exempts an application service, a user with no master key, and an upload whose
master key and every other key sent equal the held ones (canonical JSON). While a master key is held, an upload
without one, or with any key that differs from the held one, is UIA: `m.login.password` for a password session, the
`m.oauth` stage and a one-use account-page approval for an OAuth session (ADR-0797; 403 with OAuth off).

## The runtime lock and blocking calls

`handle_client_server_request` and `handle_local_http_request` each take
`HomeserverRuntime::mutex` around request state. Inbound federation takes it
for setup and narrower runtime callbacks; its core runs outside the global
lock, and prepared database commits release it, except a commit that writes a
`current_state` or membership row: local writers of those rows take only
`runtime.mutex`, so such a commit keeps it, and what memory holds after the
commit is what the commit wrote (ADR-0696). Anything holding the mutex
still blocks other clients and federation callbacks that need runtime state.

Never make a blocking network call while holding it. Wrap the call — and only
the call — in a `homeserver::RuntimeLockRelease` scope
(`merovingian/homeserver/RequestLockScope.hpp`):

```cpp
auto const result = [&]() {
    auto const unlocked = RuntimeLockRelease{};   // runtime.mutex released here
    return runtime.outbound_client->perform(request);
}();                                          // and re-acquired here
```

Both entry points publish the mutex their guard locks through
`homeserver::RequestLockScope` (the mutex, never the guard's address: ADR-0529),
which is what the default-constructed form above finds. When the guard is in
hand instead — a service function that took its own — pass it:
`RuntimeLockRelease{guard}`. **Either form releases every recursion level this
thread holds**, so a self-locking service function called from a dispatcher
that already holds the mutex still frees it outright. That is not a nicety:
releasing a single level shipped as a server-wide stall three times
(`create_room` 0.12.1, `leave_room` 0.12.3, `invite_user_by_threepid` 0.12.6).

Keep every read and mutation of runtime state outside the scope. The signing
secret is copied into an owned `core::SecretBuffer` before the release (while
`runtime.mutex` is still held) and moved into `OutboundCall::secret_key`; the call
then owns the key and can sign after releasing the mutex without dangling on the
runtime buffer.

When the released region produces values the code after it consumes, return
them from an immediately-invoked lambda — or a named function, as `join_room`
does with `perform_federated_join` — rather than declaring them above the
release. The scope boundary is then the lock boundary, and nothing has to be
default-constructed and assigned in order to survive it.

See [`docs/http-transport.md`](../../docs/http-transport.md) "Request lock and
blocking network calls".

## Federation policy and the policy server (F-21, F-42, ADR-0358, ADR-0361)

`FederationProxy::handle` calls `evaluate_inbound_federation_policy` (rule only) after `verify_inbound_federation_signature` and
before every branch, and again with the policy server just before it forwards to a worker; `handle_federation_http_request`
judges what main answers itself, and skips it where `federation_policy_decided_upstream` is set (the worker). The worker never
runs the hook. `resolve_policy_server_hook` takes a place in
`policy_server_budget` (key: the surface name; no place is "no usable decision", so `policy_server_allow_without_result`
decides), reads everything it needs from the runtime, then resolves the configured host with `discovery_network->lookup_addresses`
(operator-trusted: no deny-list) and calls, all inside one `RuntimeLockRelease` scope and within what is left of
`policy_server_timeout`. The caps derive from the request pool in `client_outbound_proxy_policy_for_pool`. A transport error is
logged at warning level. For the federation surface the hook goes through `policy_decision_cache` (ADR-0635): a real
decision is kept 30 s, one request at a time asks about an origin and the others wait for it with `runtime.mutex`
released, and an origin decided about in the last ten minutes keeps that decision when the budget has no place left. No
other failure uses a remembered decision. A pre-v12 `create_room` holds a `RoomIdReservation` from choosing its `!room<N>` ID until it returns
(ADR-0362): an identifier derived from state and used after a lock release is reserved before the release.

## Client requests that call another server

`publicRooms?server=` (GET and POST), a remote room-alias lookup (`GET /directory/room/{alias}` and `POST /join/{#alias}`), a remote user's profile (`remote_profile_response`: relays `displayname`/`avatar_url` strings, `m.tz` as a string and grammar-valid non-null custom keys within 64 KiB), remote media download or
thumbnail, the `/thirdparty/*` lookups that call an appservice (ADR-0181), and the appservice
`query_user` / `query_room_alias` hooks of `GET /profile/{userId}` and `GET /directory/room/{alias}`
(F-68, ADR-0417: one slot for the whole loop, taken only when a registration's namespace matches the
identifier, so a server with no matching appservice never answers 429) make this server
call a peer it does not control, and the spec lets clients make them
without authentication. `RuntimeLockRelease` frees the mutex, not the thread, so each holds one of
the main pool's threads for the round trip. Every such call therefore:

1. takes a slot first: `admit_client_outbound_proxy(runtime, rate_limit_client_key(...))`
   (`ClientOutboundProxy.hpp`). No slot means `429 M_LIMIT_EXCEEDED` with
   `policy.retry_after_ms`, at once, before any discovery or outbound call. The slot is an RAII
   `http::InFlightBudget::Slot`; keep it until the call has ended and take it before the
   `RuntimeLockRelease` scope opens;
2. runs under one `OutboundDeadline` (10 s directory lookups via `perform_bounded_outbound_call`,
   30 s media), which discovery and every request draw from, never longer than
   `remote_timeout`. `perform_outbound_call` makes a deadline of `timeout_seconds` when its caller gives none, and
   discovery and the request share it (ADR-0928);
3. for media, is checked against `security.media.remote_fetch_enabled` and `allow_remote` before
   anything else (`remote_media_refusal`): 404 `M_NOT_FOUND`, counted but not audited.

`POST /keys/query` answers a remote user who shares a joined room with a local user from `remote_device_lists` when it
holds a current list (ADR-0560): no slot, no call. An uncached one is filled with `GET /user/devices/{userId}`
(`key_query.user_devices`, at most `max_device_list_fills_per_key_query` (4) per request, under the same slot, server
admission and deadline as the batched query); a failed fill falls back to the batched `/user/keys/query`. Take the
fill's ticket (`begin_resync`) before the lock is released and store the answer with it; never store a snapshot
without one. A user outside the shared-room scope (`remote_users_sharing_a_room_with_local_users`, one pass per
request) is erased and asked for as before. Cached keys go through the same merge as an answer (devices asked for,
the viewer's signatures on the master key).

`POST /keys/query` and `POST /keys/claim` are the same kind of request for each remote server they name (F-17, ADR-0350). `RemoteKeyCalls`
takes one slot for all of them, and every call is `perform_bounded_outbound_call` on the remaining time of one
`remote_keys_deadline_seconds` (30 s) deadline, for at most `remote_keys_max_servers` (16) distinct servers. A server it does not ask is
reported in `failures` with `M_LIMIT_EXCEEDED`, never as a 429 for the request: the local half is answered first, and a one-time
key already claimed here must reach the client. Do not move the slot ahead of the local loop's consumption by failing the request.

`GET /rooms/{roomId}/timestamp_to_event` (`handle_timestamp_to_event`) is the same kind of request, but only when the local answer is
absent or the event found has a `prev_event` this server does not hold (`event_is_held`, ADR-0289), or, for `dir=b`, the nearest
event at or after `ts` has one (a hole between the event found and `ts` shows only there): it asks at most 3 servers with
joined members, one at a time, under one slot and one `OutboundDeadline`. It is the one such request that WAITS for a slot
(`admit_client_proxy_waiting`, polling every 25 ms with `runtime.mutex` released) until that deadline, so one client's parallel
lookups are served in turn (ADR-0306); with a local answer in hand a slot that never comes costs only the remote improvement.
Each event fetched is offered to the handler's `usable` check (status, `HistoryVisibility`, its own stored timestamp) inside
the loop, so one the user may not be given sends the search on to the next server instead of ending it.
Remote invite offers wait the same way (ADR-0307). A request waits only from a place
`InFlightBudget::try_reserve_wait` grants under the same global cap as the calls in flight (ADR-0310): waiters hold
request threads too, so with calls and waiters at the cap it is refused at once. Never wait without that place. Do not copy the wait to the unauthenticated proxies above: they keep
the immediate 429. A remote answer is used only if it is on the requested side of `ts` and closer; the event is fetched with
`fetch_remote_event_into_store` (verified, stored as an outlier) and judged again, after the lock is back, by `HistoryVisibility` and by its
own stored `origin_server_ts`, never the number the remote server sent.

The space hierarchy (`handle_client_space_hierarchy`) is the same kind of request: a child room not held locally is asked
for from the `via` servers of its link, so the walk takes one slot at its first such call (`RemoteHierarchy` in
`SpaceHierarchy.cpp`, held until the walk ends), draws every call from one `OutboundDeadline`, makes at most 16 calls
(each answer at most 2 MiB, parsed with the runtime lock released; a room past the calls ends the page and is not
absent, ADR-0902) and asks at most 3 servers per room, and answers `429 M_LIMIT_EXCEEDED` when the slot is refused. A
remote answer is untrusted: only spec fields are copied, only rooms the requested space's `children_state` names are
cached from `children`, local state beats the remote answer, and a room is shown to the user only if the user may see it
by the remote summary's own `join_rule` / `world_readable` / `allowed_room_ids`.

`GET /room_summary/{roomIdOrAlias}?via=` is the same kind of request for a room held locally nowhere (`remote_room_summary`, ADR-0556): it reuses `RemoteHierarchy` for one room, so it takes its slot with `admit_client_outbound_proxy` (never the waiting form; a request with no token answers 429 at once too), one deadline, at most 3 servers and `OutboundAnswerTrust::unverified`. A malformed `via` (any of the first 8 not a server name) is `400 M_INVALID_PARAM` before anything is looked up, and this server's own name is never a target. Local state always wins and is never replaced by the remote answer; a remote answer is shown only by its own `join_rule` / `world_readable` / `allowed_room_ids` (an unauthenticated caller: `public`, `knock`, `knock_restricted` or `world_readable` only). An alias is resolved in this server's directory only.

Every caller of `perform_outbound_call` (and its wrappers) names an `OutboundAnswerTrust` (F-43, ADR-0349). `signature_verified` is for a call
whose every use of a success body is a signature check on the whole of it and whose failure only means "no data": today the four
backfill fetches, and it alone may use the federation worker's tunnel. Everything else is `unverified` and goes over
`runtime.outbound_client`: a status you act on, a template you keep, or a choice among signed objects makes a call unverified. Do not
add a caller as `signature_verified` without a row in ADR-0349's table and in `tests/tooling/test_outbound_answer_trust.py`.

`perform_outbound_call` (every federated join, leave, knock and proxied lookup) resolves its
destination through `runtime.cached_discovery` with `DiscoveryCachePolicy::successes_only`, never
`discover_server` directly: the two calls of one join used to repeat the whole `.well-known` cascade.
It uses the cache only while the cache wraps `runtime.discovery_network` (compared by address; a test
that swaps the network falls back to the raw network), and it must never serve a remembered failure
(a retried join after the peer recovers is not refused). Keep the lookup inside the
`RuntimeLockRelease` scope. A server found although its `.well-known` request
ran out of time is kept for calls that would give that request no more seconds, where more than 10 count as 10; a
failure that can be due to the time is not kept (`CachedServerDiscovery::discover_until`). A 2xx answer with a JSON
object over main's own connection makes the entry good for every call (`confirm`); one through the worker does not
(ADR-0928).

The global cap derives from the main request pool size (`server.http.request_threads`) and the
per-client cap is `server.http.client_outbound_max_per_client` (default 3), clamped to the global cap;
`start_runtime` applies both through `client_outbound_proxy_policy_for_pool` (ADR-0751). A new
route that proxies to a remote server without one of these three is the defect. See ADR-0079 and
`docs/http-transport.md` "Client-triggered outbound proxying".

Two more requests defer to the media fetch pool the same way: a download of a reserved media ID
that waits for its upload (ADR-0212), and a URL preview (ADR-0213). A pending-upload wait is
admitted before it starts (`await_pending_upload`): under `pending_upload_waits`, at most
`media_fetch_threads - 1` at once (none with a single worker), and on a request thread with an ADR-0079 slot as well; a wait
that is not admitted answers `504 M_NOT_YET_UPLOADED` at once. Anything else that would wait on
the media fetch pool needs the same kind of cap, or it can fill the pool. A URL preview fetches a URL a
client names: it goes through `gated_fetch` in `UrlPreviewService.cpp`, which resolves and
checks every hop (redirects included) and pins the connection, and never through
`resolve_media_redirect_url` or a client that follows redirects itself.

Remote media is the exception (ADR-0121): the server runs it on the media fetch pool, not the main
pool. On the main pool `fetch_remote_media_live` runs in `RemoteMediaFetchMode::defer` and, after the
refusal, policy and cache checks, records a deferral instead of fetching; the transport admits the
request to `media_fetch_budget` and hands it to the pool, which runs it again in `admitted` mode
(no ADR-0079 slot, rate limiter not consulted again). Keep every check that can answer without the
network before the deferral, so a refusal or cache hit never costs a pool slot. Fetches of one remote
file are coalesced (`RemoteMediaFetchCoalescer`): never wait on the coalescer with `runtime.mutex`
held, and never take `runtime.mutex` while holding its mutex.

## One membership exchange per user and room (ADR-0252)

A federated join, knock or leave releases `runtime.mutex` for its exchange with the resident. It frees the mutex, not the
thread, so each takes a client-outbound slot on its federated branch first, before the claim, and holds it until it
returns; none free is `429 M_LIMIT_EXCEEDED` with `retry_after_ms` (ADR-0622). A route passes `rate_limit_client_key`.
Before releasing it, take a `MembershipExchangeClaim` for the (room, user) pair; `join_room`,
`knock_room` and `leave_room` refuse a claimed pair with 429 `M_LIMIT_EXCEEDED` before reading
anything. A new path that changes a user's own membership over federation takes the claim, and a
new entry point that changes it checks `membership_exchange_refusal` first, or a concurrent request
is overwritten when the exchange commits.

The `make_join` race of `perform_federated_join` runs as at most `join_parallelism` worker tasks (`std::async`, parked in
`orphan_futures_` when the caller stops waiting), never one thread per candidate. Their shared state is `MakeJoinRaceState`:
a worker takes the next candidate with `next_candidate()` when it has finished the last, and is handed none once a winner
exists or `cancel()` has been called (the caller calls it as soon as its wait ends); every call carries the race deadline as
its `BoundedOutboundLimits`, or the join's deadline when `join_race_deadline_seconds` is 0. The request's client-outbound
slot is an `OutboundSlotShare`: `join_room` keeps a share until it returns, and the race state takes another with
`adopt_slot()`, which the last worker to end gives up (`worker_finished()`, run by `MakeJoinWorkerExit` on every way
out). The slot goes back when both are gone, so the client's budget counts the join during `send_join`, the key fetches,
the store and the parked PDUs, and while any call of a loser runs (C33, ADR-0725, ADR-0927). The race, `send_join` and
the key fetches end at one `federated_join_deadline`. A new exchange that changes a user's membership through another
server takes its slots with `admit_membership_exchange`, or `admit_leave_exchange` if it ends a membership, not
`admit_client_outbound_proxy` (ADR-0927). A new kind of event a join must not lose gets its turn in
`send_join_key_turns` (ADR-0927). A new task started for a client request that
outlives the request is bounded the same way: a fixed number of workers, no work started after the request ended, and the
request's slot held until the last one ends.

## Remote invites: reject, accept, rescind (Complement run 10)

An invite from another server leaves this server with a `memberships` row (`invite`) and a `PersistentInvite`
record, and no room state (an invite for a room whose state is held is judged against it). Three things act
on that record, each by the inviter's server, which the spec calls a resident server ("Leaving Rooms
(Rejecting Invites)", "Joining Rooms"):

- `leave_room` rejects it with `make_leave` / `send_leave` to `invite_sender_server` (a version 12 room ID
  names no server). If that server cannot be reached, answers with an error or does not take the leave, the invite is
  ended as a local `leave` row: it must not depend on the server that sent it (ADR-0965). A template that is refused is
  a 502 and the invite stays, but the next rejection of the same invite does not ask again (`failed_invite_rejections`
  holds its event ID).
- `end_remote_invites` (`RemoteInviteEnding.cpp`) ends invites without an event: to make room for another
  (`database::plan_remote_invite`) and with a deactivated account. The one place that does it (ADR-0965).
  Room for a new invite is made in the transaction that stores it: pass `remote_invites_to_end` to the writer.
- `join_room` with no `via` uses `invite_sender_server` as the candidate, with the room ID's domain behind it.
- An invite this server sends to another server's user (`invite_user`, createRoom's `invite` list) is offered
  to that server first (`deliver_remote_invite`, ADR-0293) and stored and sent to the room's other servers only
  after it accepted. Only an unreachable server falls back to `queue_remote_invite`. Never go back to queueing
  first: the invitee's client acts on what a third server shows it. For an unreachable server `invite_user` queues
  before it stores, and answers 503 with nothing stored when the queue refuses (ADR-0307); never report an invite
  sent that was neither delivered nor queued. createRoom offers all of its remote invites under one
  `OutboundDeadline` and tries to queue those left when it runs out; never give each offer its own full timeout.
  `deliver_remote_invite` turns its timeout into one absolute deadline that the exchange and `check_invite_answer`'s
  key lookups share: never start a fresh timeout for checking the answer.
  Every offer holds an ADR-0079 slot (`admit_client_outbound_proxy_waiting`: one per `POST /invite`, one for all
  of a createRoom's), waited for within that deadline; with none the invite is queued if the queue takes it. A
  refused queue fails `POST /invite` (503, nothing stored), while createRoom keeps the room and logs
  `room.create.invite_not_queued`: never assume every invite left over was queued. An offer whose deadline has
  passed is not started, even with a slot (`remaining_seconds()` 0 means the outbound default).
- The invitee's answer is not trusted (ADR-0302): `check_invite_answer` requires the event sent (same
  reference-hash ID) validly signed by the invitee's server, and returns this server's own event with only those
  verified signatures merged in (`with_server_signatures`). That co-signed event is what `invite_user` stores and
  sends on; createRoom replaces its already stored invite with it (`store_cosigned_invite`). An answer that fails
  is `refused` (502), never `delivered`, and never queued. The key lookup runs with `runtime.mutex` released.
- `offer_and_store_remote_invite` runs the room's auth rules for the composed invite against the CURRENT state when
  `runtime.mutex` is back (`composed_event_is_still_authorised`, ADR-0536): an inviter banned or demoted during the
  exchange is `403` with nothing stored or sent. Membership alone is not rechecked in its place.
- The invite handler judges an invite against held room state only while a user of this server is joined to the
  room (ADR-0301); after a federated leave the state is stale. `room_state_is_current` (`RoomResidency.hpp`) is the
  one test; the invite handler and `rescind_invite_from_inviter` use it and must agree. For a room this server is in, it stores no event (the
  transaction's copy places it) and `/sync` and sliding sync hide the invite until the state has it
  (`InviteRoomStateIndex`, built once per request: never scan the store's state per invite).
  Do not store the event in the handler, or make the invite visible before the state has it.
- An invite whose event is stored already is answered as the first time and writes nothing (`classify_repeated_invite`,
  ADR-0964). Keep it after every check that refuses the user and before the limits: a 5xx makes the sender repeat it.
- The leave that rejects an invite is stored as an outlier (ADR-0294), or `/sync` has no leave event to report.
  Always, whatever the room's residency: the resident's fan-out of an accepted `send_leave` excludes the server
  that sent it, so no transaction brings it back. Never make keeping it depend on `room_state_is_current`.
- `rescind_invite_from_inviter` (`LocalHttpRouter.cpp`) turns a `leave` PDU for the invitee, sent by a user
  of the inviter's own server, into a `leave` for rooms whose state is not held. Nobody else can withdraw an
  invite this way.

A ban leaves a local user with no membership that makes this server interested in the room, yet the unban is
a PDU about that user: `concerns_local_member_with_row` admits an `m.room.member` PDU about a local user who
has any row for the room, to the ordinary receipt checks. Do not narrow it back to joined users, or the ban
stays for ever and the invite an unban makes valid is refused.

`stripped_state_pdus` (`RoomService.cpp`) is the one place that builds `invite_room_state` and
`knock_room_state`: the stored signed PDUs of the stripped-state types, without `unsigned`. The client's
`invite_state` / `knock_state` are stripped from whatever the record holds (`build_invite_state_events_array`).

## Restricted joins as the resident (R04, ADR-0184, ADR-0185)

`decide_restricted_join` (`RestrictedJoin.cpp`) is the only place that decides whether a
non-member may join a restricted room through an allow condition, and which local user
authorises it. Three callers use it and must stay in step: the `make_join` template provider
(names `join_authorised_via_users_server` and adds that user's member event to `auth_events`,
or refuses with 400 `M_UNABLE_TO_AUTHORISE_JOIN` / `M_UNABLE_TO_GRANT_JOIN` or 403
`M_FORBIDDEN` via `MembershipEventTemplate::error_status`), the `send_join` acceptor (co-signs
with `sign_invite_event` only when the decision authorises the named user, before the auth
checks and before storing, after `without_signatures_of` drops whatever the joining server filed
under our name; refuses unsigned otherwise), and `compose_signed_event` (refuses any local join
naming a local authoriser the decision does not accept, so `PUT /state` cannot skip the check;
a join by a user already joined has the field dropped instead, ADR-0185).
An allow condition counts as verifiable only while this server is joined to the room it names:
state kept after leaving is not current. Federation workers relay `make_join` to main
(`membership_template_ingest`), since allowed rooms may live in another shard; main refuses a
frame whose user ID is malformed or local. The decision reads state under `runtime.mutex`, takes
the room version through `declared_room_version`, and is bounded by
`max_restricted_join_conditions` (32).

### A local join no local user can authorise goes through another resident (ADR-0287, ADR-0288)

When `join_room` gets `unable_to_grant` for a local user (a condition holds, no local user can
invite), it does not refuse at once. It takes the `MembershipExchangeClaim`, runs
`wait_for_in_flight_room_events` (releases `runtime.mutex`, takes and drops the room's stripe
mutex, restores it: an event being applied now may be the power-levels event that gives a local
user the power) and decides again. Still `unable_to_grant`: `join_through_other_resident` makes
the federated handshake (`perform_federated_join` with
`FederatedJoinPurpose::join_through_resident`) to at most `max_restricted_join_fallback_candidates`
(4) servers from `restricted_join_fallback_candidates` (the client's named servers first, then
other servers with joined members; never this server), offering only the room's own version. Rules:

- Only `unable_to_grant` goes remote. A user meeting no condition (403) or a condition this server
  cannot verify (`unable_to_authorise`) is refused here, so the handshake never runs for a user this
  server has not found entitled. `decide_restricted_join` stays the only place that decides.
- The room's state is already here. Never feed the answer's `state` / `auth_chain` to
  `ingest_send_join_state`: that path seeds a room the server holds nothing of and would replace
  state it holds. The join is stored as a received PDU through `federation.pdu_sink`
  (`origin` = the resident), so the auth rules judge it against this server's own state.
- What is stored is this server's own signed join with only the resident's authorising-server signatures
  merged in (`with_server_signatures`, ADR-0302), never the resident's copy: the event ID and the signatures
  are over the redacted form, so a resident can change a display name and keep both.
  `verify_resident_signed_join` requires the resident's `event` to have the reference-hash ID of the join this
  server signed and to name an authorising user of another server, then
  `filter_verified_send_join_events` verifies the combined event: this server's signature and the authorising
  server's (ADR-0171). Never store a join authorised by a server whose signature was not checked.
- A sink answer of `already_stored` (the co-signed join reached this server first, in a transaction) is a
  success only if `join_event_made_member` holds: that event is accepted, is the user's current member state,
  and the membership is `join`. Any other stored copy leaves the join failed.
- If no candidate succeeds the client gets the original 403, not an upstream error.

### A first restricted join takes the resident's co-signature the same way (ADR-0745)

When this server holds nothing of the room, `perform_federated_join`'s join names an authorising user of the resident's
server whenever the make_join template did. It then calls `verify_resident_signed_join` on the answer's `event`, and the
verified combined event is what `authorize_send_join_answer` judges and what `join_room` stores. A missing, unsigned or
wrongly signed `event` is 502 with nothing stored. Never authorise or store this server's own copy of such a join: it
lacks the signature rule 4.3.5 requires, and every other server rejects it.

## A resident's answer to our send_join is a receipt (F-45, ADR-0369)

`perform_federated_join` runs the answer through `filter_verified_send_join_events` (room, signatures, then the content
hash: a mismatch is redacted) and `authorize_send_join_answer` (auth rules, dependency order) before anything reaches
`ingest_send_join_state` or the auth-chain writer. Both run with `runtime.mutex` released. An event that fails is dropped,
never stored `rejected`. Do not consult the store in the check, and do not recurse over `auth_events`: the resident
chooses the depth. A join through another resident (ADR-0287) never feeds the answer to these writers, so it skips this.

## A resident's make_join, make_leave and make_knock template is held to the event format before it is signed (F-13)

`perform_federated_join`, the remote branch of `leave_room` and `knock_room` complete the resident's template
(`claim_membership_event_template`, then the join's profile or the knock's reason) and call
`membership_template_format_refusal` on the completed event BEFORE the content hash and signature: it is
`federation::pdu_format_violation` with the template's room version policy (64 KiB without `unsigned`, at most 20
`prev_events` and 10 `auth_events`, arrays, an integer `depth`). A violation is 502 with nothing signed, sent or stored.
The check sits after the last edit of the event, so a new field added to a template goes in before it. The three
outbound calls pass `membership_template_max_response_bytes` (four times `events::max_event_size_bytes`), never the 16 MiB
default. The size limit does not count the `hashes` and `signatures` added afterwards, as for a received PDU.

## The answer to a send_join is planned before the join is stored (F-23, ADR-0366)

`SendJoinAnswer.cpp` is the one place the answer's contents and size are decided. The acceptor calls
`plan_send_join_answer_cached` (event IDs and JSON sizes: a room-wide base, cached until the room's state changes, and
what this one request changes, ADR-0624; never plan a whole answer per request under the lock, and a new writer of a
current state row moves `database::room_state_revision` after it writes the row to memory, ADR-0697) after
it has judged the join and before it takes a stream ordering, refuses with 503 and nothing stored when
`send_join_answer_fits` says no (`join_response_max_size` as the body, `worker_ipc_frame_bytes` with every event at twice
its size as the frame), and only after the store copies the events out, once, with `collect_send_join_answer`. Never build
the answer after the join is stored, and never let a path add events to it without adding them to the plan. `omit_members`
reaches the acceptor as `InboundPduEnvelope::omit_members` (set from the request target by `handle_send_membership`, carried
from a worker in the `membership_ingest` frame; main takes only that flag from the frame). A join already stored is
answered again from current state (`resent_send_join_state`, ADR-0372), never from the state at its `prev_events`, which
date from `make_join` and may predate a ban, but only while it is stored `accepted` and is the sender's current
`m.room.member` state, otherwise 403 with no state (F-10, ADR-0591); it is never stored or sent on a second time. The same
test covers a resent leave and knock. Before any of this the acceptor refuses a room with no local member
(`membership_admission_refusal`: `send_knock` 404, the others 403), except a `send_leave` from a remote user who holds a
`join`, `invite` or `knock` row there (`remote_member_may_leave`, ADR-0747: one stored leave per row), then an event that is not the endpoint's membership
about its own sender from a user of the origin (`membership_agreement_refusal`, 400 `M_INVALID_PARAM`; it runs before the
resend answer, so a stored leave relayed as `send_knock` is never answered), and an event that auth rejects or soft-fails is refused
(`membership_outcome_refusal`, 403) and never stored (F-12). Both run in the acceptor, which the direct path and the worker relay share. `servers_in_room` is "before the join", so it counts the joiner only if the answer's state has them joined. Without `omit_members` the auth chain still repeats the state events; the spec allows the
deduplication only with the parameter. `send_leave` and `send_knock` carry no state or chain (a knock's stripped state is a
fixed small list), so they have no size to plan.

## The resident sends accepted membership events on

As the resident, the `membership_acceptor` stores an accepted `send_join`, `send_leave` or `send_knock` and then
calls `federate_accepted_membership_event` (`RoomService.cpp`) with the stored copy, so every other server
with a joined member learns of it (spec, "Joining Rooms" and "Leaving Rooms"). The requesting server is
excluded, and so is this one. It runs only for an accepted event, never a rejected or soft-failed one, with
`runtime.mutex` held, and it only enqueues. It must stay in main: a federation worker has no dispatch
worker and no signing key. A new path that stores a membership event received from another server as the
resident calls it too; it shares `queue_event_to_room_servers` with `federate_local_event`, so do not build
another transaction by hand.

## Federation worker relays are untrusted input

A frame from the federation worker is input from the process most exposed to
hostile traffic, not a verified fact. Every worker-to-main relay that carries a
PDU (`pdu_ingest`, `membership_ingest`, `invite_ingest` in `WorkerPool.cpp`)
re-verifies the sender server's signature with main's own
`remote_key_resolver` and rebuilds the envelope from the verified event before
anything is persisted (ADR-0071). It also verifies a restricted join's
authorising-server signature (`federation::verify_join_authorising_server_signature`,
ADR-0171), as backfill ingestion does. Do it before taking `runtime.mutex`: resolving
a key may go to the network. That lookup counts for `verified_relay_origin`, the server whose request main verified and
the worker is serving, never for the `origin` the frame claims (`resolve_verification_key_caused_by`, ADR-0966). Without
that server the frame is refused before anything else, with an answer the sender tries again after (ADR-0991): in
production call only the overload of a handler that takes the channel. A new
relay that carries a PDU follows the same pattern. `invite_ingest` also refuses a frame with a blank `origin` (so the invite handler's sender-equals-origin guard
always runs) and judges the verified inviter's server against the room's ACL, as `pdu_ingest` and `membership_ingest` do (F-14).

An EDU relay (`edu_ingest`, `handle_edu_ingest_request`) carries no signature, so it is bound to the body main
authenticated instead (F-74, ADR-0395): `WorkerPool::handle` gives the pending request one digest per EDU of a verified
`/send` body (`verified_send_edu_digests`), and the handler hashes the relayed pair before taking `runtime.mutex` and
admits it only through `IpcChannel::consume_pending_edu`. Never admit an EDU relay on origin alone, and never run the
sink with the channel's pending lock held.

The one-time-key claim and the key, device-list and profile query relays (`otk_claim_ingest`, `device_keys_query_ingest`,
`user_devices_ingest`, `profile_query_ingest`) reach tables the worker's database role is denied, and a claim deletes
keys, so they are bound the same way (GHSA-3p5v-vrg8-f545, ADR-0595): `WorkerPool::handle` gives a verified request one
permit (`federation::verified_request_relay_digests`), and each handler hashes the frame's argument with
`federation::worker_relay_digest` before taking `runtime.mutex` and admits it only through
`IpcChannel::consume_pending_relay` once the mutex is held, answering a refusal with the provider's empty answer. A new
relay that reaches data the worker's role cannot read gets a `WorkerRelayKind`, a case in
`verified_request_relay_digests`, and this check; a relay of data the worker may read needs none.

The worker's store requests (`room_list_request`, `room_snapshot_request`, `server_keys_request`) are answered by
`WorkerSnapshotService` on `snapshot_pool_`, never on `handler_pool_` and never under `runtime.mutex` (ADR-0733). A room is
read for a worker only under a permit: the channel's one room listing, or a `room_sync` main sent, which
`notify_room_changed` records before it sends the notification (ADR-0735). Never add a path that reads a room because a
worker named it.

Main never signs on a worker's behalf (ADR-0078). A `sign_request` frame is refused
inline by `refuse_forbidden_worker_request`, which takes no runtime and so cannot take
`runtime.mutex` or reach a crypto provider; the handler calls it before any other frame
type. Do not add a worker-to-main frame that signs caller-supplied bytes.

## A re-sent PDU (ADR-0285)

`ingest_pdu_event` answers `PduIngestionStatus::already_stored` for an event ID this store holds in the PDU's
room, in any status but one, before it parses, allocates a stream ordering or sync stream ID, or judges anything
(`answer_for_stored_pdu`). The check is made again, with the room stripe and `runtime.mutex` held, after any
missing-history fetch and before the ordering is reserved; that one is the race-proof one, because an ingest
applies its event to the in-memory store before it releases the stripe. The exception: an `outlier` in a resident room
that is not the current state of its key is judged when the server of its sender delivers it
(`awaits_its_own_delivery`, ADR-0919). Keep nothing between that check and
`store_received_event` that releases either lock. An event an earlier version stored without its bookkeeping
(`event_is_unfinished`, ADR-0953) is finished before it is answered; a check that skips a stored PDU asks this too.

## A received event is one transaction (ADR-0952)

Every path that places a remote event in a room goes through `store_received_event`, and so does the backfill: the
event or its new status, its state groups, the forward extremities and all that the resolution changes in current
state. Never commit one of them on its own, and never answer a PDU as handled when that commit failed. The caller's
commit function releases `runtime.mutex` only when it is told that no shared row is written (ADR-0696); do not
remember a resolution, or skip the recomputation, after a commit that let a local send in between.

The lock order is the room stripe, then `runtime.mutex` (ADR-0848). `ingest_pdu_event` releases and re-takes
`runtime.mutex` with the stripe held, so it refuses (`internal_error`, nothing done, an error logged) a caller that holds
`runtime.mutex` at any level: that caller would take the stripe under it and can deadlock against an ingest of the same
room. Call it, or `federation.pdu_sink`, inside a `RuntimeLockRelease` scope, as every production caller does. Never make
it release the caller's lock itself. `pdu_event_already_stored` takes `runtime.mutex`
itself, for the `/send` handler's probe and for `handle_pdu_ingest_request`.

## A state that one server listed (ADR-0917, ADR-0918)

Only `StateBookkeeping.cpp` writes or tests the `sa:` prefix of a state group ID. A new path that makes a
`StateBeforeResult`, `NewEventBasis` or `EventBookkeeping` must carry `asserted`. Judge an event on a room state only
through `judge_on_room_state`; never store `rejected` for a state with `asserted` set.

## A join sent by another user is refused at receipt (ADR-0612)

The auth rules allow a join for a room's creator citing only the create event, whatever its `sender`, and they must stay
as the spec writes them. So every path that admits a remote event asks `events::join_names_another_user` after them:
`ingest_pdu_event` and `verify_and_store_backfilled_event` store a match `rejected`, the membership acceptor answers 403, and
`authorize_send_join_answer` drops it. A new path that admits a remote event calls it too.

## Recovering a PDU whose history is missing (A8)

`backfill_missing_pdu_references` (`LocalHttpRouter.cpp`) asks the sending server for what a PDU lacks, using
only endpoints the spec requires and the origin may be asked for. A recovery needs a `PduRecoveryPermit`: without one
the PDU is retained and nothing is fetched. All PDUs of one request share `backfill.timeout` (ADR-0949).

- `POST /get_missing_events`: `latest_events` is the PDU itself (the spec: the events to retrieve the previous events
  for; the origin does not return them) and `earliest_events` is this room's forward extremities, at most ten. Never
  the PDU's `prev_events` as `latest_events`, and never the events this server is missing as `earliest_events`.
- `GET /event/{eventId}` for each named event the store lacks, and for every event a `/state_ids` snapshot names.
  `GET /event_auth` is the last resort for one event whose own auth events are not stored, never the first step: a
  peer need not serve it.
- An event the origin returns from `/get_missing_events` that is over 65536 bytes, not canonical JSON or has a
  `state_key` over 255 bytes (`returned_pdu_is_well_formed`) is dropped, and the recovery ends there: the same
  history is not then fetched through `/event`, `/state_ids` or `/event_auth`.
- A fetched PDU that cannot be placed yet goes into `HeldPdus` for that one recovery (bounded, in memory only, verified
  from scratch when placed). The state is asked at `state_snapshot_targets`, the nearest `prev_event` no held PDU can
  supply, never at a prev_event that was already fetched; held PDUs are placed oldest first afterwards.
- A snapshot fetches every missing named event before it stores any, so an auth chain the origin cannot supply leaves
  nothing stored.
- A recovery asks the origin for a listed state event at most once (ADR-0760). A state event a `/state_ids` snapshot
  listed and the origin did not supply is kept in `BackfillBudget::unsupplied_events`, and a later snapshot that lists
  it (neither held nor stored since) ends before it fetches any of its events. Only `backfill_state_ids_snapshot`'s listed-event fetch records or consults the set: the
  per-reference fetch and a snapshot's target fetch ask as before, since the target is fetched again once its state is
  known (ADR-0069). The set lives only as long as the recovery's `BackfillBudget`; the deferred retry asks again.
- An event whose signature does not verify with any key this server can get goes into
  `BackfillBudget::unverifiable_events` and never into the store (ADR-0956). The state is asked at the held PDUs above
  it, never at it, and a list is used without it (`may_leave_out`), unless it is the listing server's own. Its key
  then takes the value held here: never just omit it, since a list could so drop the power levels. A refused or late
  key lookup (503, 504) does not make an event unverifiable, nor does one while the server's name is in the
  `RecoveryKeyQueue`, until the PDU has failed `max_attempts_awaiting_key` retries.
- Never place an event on a listed state directly, only through `compute_state_before_with_list`: it resolves the list
  with the states after the `prev_events` known here and fills in what the list leaves out. An accepted event retires the
  extremities it cites, so whatever its state lacks of them, a ban for one, is undone (ADR-0956). The result is not
  remembered as the resolution of the known groups.
- `verify_and_store_backfilled_event` is called with `runtime.mutex` released. It takes the room stripe and then
  `runtime.mutex` itself once its last signature check (which may fetch a key) is done, and holds them through the
  authorization reads and the write. Never read the store in it before that point.
- `verify_and_store_backfilled_event` stores an event with resolvable but disallowed, rejected or denied `auth_events`
  as `rejected` (after-state equal to its state-before), never drops it; only an unresolvable auth event is a gap.
  Dropping it left every event that named it unplaced.
- It also authorises an event against the current state and stores a failure `soft_failed`, with its state group (F-16,
  ADR-0371); so does an `outlier` gaining a state group, because the group is what makes it visible to read paths. Do not
  store a fetched event with a state group and status `outlier` without that check.

## Read paths that return room events or state

Every client-server endpoint that returns room events goes through `sync::HistoryVisibility`
(one instance per request), and every one that returns room state or the roster goes through
`sync::room_read_access_for`. The rules, and why, are in `src/sync/AGENTS.md` ("History
visibility and room read access") and ADR-0084. Checking "is the user a member" is not enough:
the user may be joined but not entitled to an old event, and a user who has left or been banned
may still read what they saw. Today these are `/messages`, `/context`, `/event`, `/search`,
`/relations`, `/threads`, `/sync`, sliding sync, `initialSync`, `/members`, `/joined_members`,
`/state`, `/state/{type}/{key}` and `/timestamp_to_event` (a user who cannot read the room gets 403; an event
`HistoryVisibility` withholds is stepped over). An unexpired MSC4354 sticky event is visible to every user joined now,
inside `HistoryVisibility` (ADR-0858); never add the exemption in a handler. A new endpoint of that kind gets a
conformance scenario in `tests/conformance/test_history_visibility_conformance.cpp`. `/notifications` is the one
deliberate exception (its rows are created at delivery for a then-joined user); say so if you
add another.

## Body size limits

- **Default cap**: `rt.limits.max_body_bytes` (64 KiB) — applied at the top of the dispatch function
- **Media uploads**: bypass the default cap; use `config::parse_size_limit(rt.homeserver.config.security().media.max_upload_size)`
- The transport (`HttpServer.cpp`) reads a media upload body larger than its 1 MiB cap only after
  `media_upload_authentication_refusal` has accepted the head's access token (HTTP-1, HTTP-6,
  ADR-0077); an unauthenticated one gets its 401 before a byte of the body is read. A new route that
  accepts large bodies must get the same pre-body authentication, not just a larger cap.
- Any new endpoint that accepts large bodies must explicitly opt out of the default cap

## Connections and worker threads (ADR-0077)

`HttpServer.cpp` never lets a worker wait on a quiet connection: `HttpConnectionDispatcher` holds
every connection that is not being served and hands it to the main pool only once it is readable,
at most `max(1, pool / 4)` per client address. Code in a request round must therefore not wait for
the *next* request or for a client that has gone quiet; return the connection (`continue_keep_alive`)
and let the dispatcher wait. A connection is owned by exactly one of the dispatcher, one pool task,
one sync-pool task, one media-fetch-pool task or the notifier's parked-poll registry
(`std::unique_ptr<HttpConnection>`); pass it on by moving it, never by sharing it.

No thread of any pool waits for a client to read either (ADR-0970). Every response goes through `respond` (or
`respond_error`), which writes what the socket takes at once and gives the rest to the dispatcher with the connection:
after `RoundOutcome::transferred` neither `owner` nor the connection may be touched. Never add a write that polls.

A `/sync` or sliding-sync long-poll with nothing to return does not keep its sync-pool thread (ADR-0569): the
sync-pool task takes the user's cursor, reruns, and parks (`SyncNotifier::park`) its `ParkedSyncPoll` in
`ParkedPollRegistry` with the deadline; a publish for that user, or the deadline, resumes it on the sync pool
(`resume_parked_poll`, `run_sync_poll`). Rules: take the cursor BEFORE the rerun and park with that cursor; never
run a request from the registry thread or a publisher; never touch a poll after `park()` succeeded (it may already
be running on another thread); `HttpConnectionDispatcher::Impl::request_stop()` stops the registry (closing every
parked poll) before the pools stop. `sync_max_in_flight` bounds parked, queued and running waits together
(ADR-0570); a refused park falls back to the in-thread slice wait (`long_poll_wait` with the held cursor).

## Work under the runtime lock is bounded by the request

Anything done while `runtime.mutex` is held must not grow faster than linearly with input a
client, sender or remote server controls, and per-user rows that requests scan must be capped
(security audit run-1). Examples in this module:

- `parse_federation_media_multipart` runs under the lock on a body a remote server chooses. It
  refuses a boundary over 70 characters and finds delimiters with a linear scan; keep it linear
  (ADR-0176). It also stops splitting at a third part (`split_multipart_body` takes `max_parts` 2 and returns before it
  parses or stores the part), so memory and parsing work do not grow with the delimiter count (F-15);
  `FederationMediaPart::parts_parsed` is the counter a test reads.
- `PUT /directory/room/{roomAlias}` and `POST /createRoom` with `room_alias_name` refuse a new alias past
  `max_room_aliases_per_user` (the creator aliases) or, for the PUT, `max_room_aliases_per_room` with `400 M_TOO_LARGE`,
  after the validity, power, exclusivity and already-exists answers and before anything is written (createRoom before
  any room is made). An application service (a masquerade token) is exempt from the per-user cap only; room upgrade
  moves aliases uncapped. The alias listing and `appservice_room_aliases` use `room_aliases.aliases_of_room`, never a
  loop over the table (ADR-0581).
- `PUT /user/{userId}/account_data/{type}` refuses a new global type past
  `max_global_account_data_per_user` with `400 M_TOO_LARGE`, and always allows an update to a
  type the user already holds (ADR-0173). `PUT /user/{userId}/rooms/{roomId}/account_data/{type}`
  is written only for a room the user holds a membership row in, and refuses a new type past
  `max_room_account_data_per_room` per room the same way (ADR-0197). Server-written rows (`m.tag`,
  `m.fully_read`, `m.push_rules`) are never refused by the type cap, but every account-data row, theirs included, is
  refused past `database::max_account_data_row_bytes` (256 KiB, ADR-0339). A row a client can make larger is also refused
  with `400 M_TOO_LARGE` when it would grow the user's rows past `max_account_data_bytes_per_user` (ADR-0931): write it
  with `set_account_data_within_bytes` or a capped writer. Only `m.fully_read`, one short row per room, uses
  `set_account_data`. `PUT .../tags/{tag}`
  refuses a tag name over 255 bytes (400 `M_INVALID_PARAM`), a value over `max_tag_value_bytes` and a new tag past
  `max_tags_per_room` (400 `M_TOO_LARGE`).
- `PUT /sendToDevice` names at most `ClientApiLimits::max_send_to_device_deliveries` (1000) local devices, a `*`
  counting one per device, and every message is at most `max_to_device_message_bytes`: over either is 413
  `M_TOO_LARGE` with nothing queued (ADR-0335, ADR-0336). The devices of the named users come from one pass over
  `store.devices`; never scan the device table per entry. The database layer reads a batch's recipient users through
  the per-user index (`index_to_device_recipients`, ADR-0618) and never walks the queue per message. It names at most
  256 remote servers that share no room with the sender (ADR-0924). Send the EDUs of a request through one
  `OutboundEduBatch`; never call `DispatchWorker::enqueue` in a loop (ADR-0921). The batch puts all EDUs for one server
  into one transaction, so use one for a whole job pass too (ADR-0962). Its local deliveries are charged to the sender
  in `HomeserverRuntime::to_device_deliveries`, as are those of a remote server in the EDU sink; charge after the commit, never before (ADR-0961).
- A device change that is repeated is announced again unless it is both stored and in
  `HomeserverRuntime::announced_device_changes`; note it there only after the record and the broadcast succeeded
  (ADR-0319, ADR-0962). Ask and note with the audience of the servers that the broadcast goes to, read once.
- The invite handler asks `database::invite_is_over_store_caps` before it signs and again on the signed record, and answers
  403 `M_FORBIDDEN` past the limits (ADR-0619). `knock_room` asks it before the exchange. What a knock keeps of the
  resident's answer goes through `bounded_knock_room_state` before any signature check (ADR-0620); it keeps one entry
  per (type, state_key), the last, and a user's knock records are capped in bytes (`max_remote_knock_bytes_per_user`,
  2 MiB), because every `/sync` reads them under the lock (C31, ADR-0708). `build_invite_state_events_array` and
  `build_knock_state_events_array` read the record by reference (`find_invite_row`), never `find_invite`'s copy.
- A client transaction ID is part of an idempotency key with the request's device (`authenticated_request_device_id`),
  never the user alone, on `/send`, `/redact` and `/sendToDevice` (ADR-0380); an `eventType` or `txnId` over 255 bytes
  is `400 M_INVALID_PARAM` before the lookup (`client_txn_part_is_too_long`). Only the to-device `client_txn_ids`
  rows are pruned, by the `client-txn-prune` job (ADR-0381); a new path that records a transaction takes the
  device and gets the bound.
- `POST /room_keys/version` takes its number from `database::create_key_backup_version` (never from a scan of the
  versions held), and `DELETE /room_keys/version/{version}` deletes the version's sessions in the same transaction
  (ADR-0384).
- `POST /keys/upload` judges its whole body (device keys, then every one-time and fallback key's signature) before it stores or announces anything: a refused request leaves no key and no device-list change. A new check goes in the judging part, never after a write.
- `POST /keys/upload` checks the shape and size of every one-time and fallback key before storing anything
  (`uploaded_key_shape_refusal`, 400 `M_BAD_JSON`), and `device_keys`, each cross-signing key and each signed key of
  a signature upload are at most `max_uploaded_key_document_bytes` (400 `M_TOO_LARGE`, ADR-0338). A new key upload
  path does the same.
- `POST /keys/upload` refuses, before any write, a request that would leave the device holding more than
  `max_one_time_keys_per_device` one-time keys or fallback keys of more than `max_fallback_keys_per_device` algorithms
  (400 `M_TOO_LARGE`; GHSA-3p9g-gpvx-2cx9, ADR-0594). A fallback key's algorithm is `database::fallback_key_algorithm`,
  the function `store_fallback_key` replaces by: never compute it another way, or the cap and the replacement disagree.
  A held algorithm is a replacement and is never refused, even on a device above a lowered cap: only a request that adds
  an algorithm is judged against it. Any new per-device key material gets a cap the same way.
- `POST /keys/signatures/upload` stores its signatures with `database::store_key_signatures` (one transaction) and counts the signer's rows with `for_each_signer_key_signature`; the merge into a published key reads `key_signatures_for_target_key` (run-3 C14, ADR-0672).
- `PUT /room_keys/keys[...]` refuses a session over `max_uploaded_key_document_bytes` (16 KiB) with `400 M_TOO_LARGE` before the session-count check, and the backup's `etag` is `key_backup_etag`, a hash of the version and `database::key_backup_content_digest`; never rehash the sessions (run-3 C22, ADR-0673).
- The same PUTs refuse, before any write, a request that adds bytes and would leave the user above
  `max_key_backup_bytes_per_user` over all versions. One that only replaces held sessions may take a sixteenth more, so
  that a better copy of a key is never refused for a few bytes; each refusal logs `key_backup.upload_refused` once, with
  no key material (`key_backup_put_cap_refusal`, ADR-0931).
- An answer with a user's stored account data or backup sessions is made in three steps: ask `acquire_answer_memory` for
  the bytes of the rows, copy their text with `runtime.mutex` held, let the mutex go and only then make the JSON, one row's
  tree at a time, as `SerializedJson`. Null is answered with `answer_memory_refusal` (429) before any state of the request is
  recorded, the presence of a sync included: `apply_presence_of_served_sync` runs once nothing can refuse the sync any more. Once the
  body is made and the tree is gone, `keep_memory_of_body` leaves the size of the body in the permit, which goes into
  `LocalHttpResponse::memory` and is given back when the answer has been sent. A row that is not JSON is an empty value,
  never an empty body (ADR-0932, ADR-0937).
- An answer with a room's state chooses its events under `runtime.mutex` as `StateEventRefs`, by the type, state key and
  sender of the rows and never by parsing. It asks `acquire_answer_memory` once, for everything it carries and before it
  changes anything, lets the mutex go (`RuntimeLockRelease`) and writes them with `append_state_events`. After the release
  use no reference, iterator or view into the runtime. Never keep the parsed trees of more than one event: append each to a
  `SerializedArrayWriter`, or keep it as `SerializedJson` where several parts share it (`SearchContextParts`). False from
  `append_state_events` is a 500. Nothing in the main process may remove a row of the event table while an answer can name
  it (ADR-0936).
- `POST /keys/query` is refused whole with `413 M_TOO_LARGE` over the same cap and reads each requested local user's device keys with `database::for_each_user_device_key`, never by looping `device_keys` (run-3 C19, ADR-0671).
- `POST /keys/claim` is refused whole with `413 M_TOO_LARGE` when it names more than `federation::max_key_request_entries` users plus devices, before any key is claimed, and merges a remote answer through a hash set of the users the response holds (run-3 C13, ADR-0670).
- `POST /keys/claim` keeps a remote server's answer only for the users and devices asked of it
  (`federation::accept_remote_key_claim_response`), never overwrites a user the response already holds, and answers
  500 if the response cannot be serialised: use `json_serialize_checked` on any response that holds members a remote
  server chose (ADR-0337).
- `POST /createRoom` `invite_3pid` entries are counted with `invite` against `max_create_room_invites`, are validated
  (shape, `id_access_token`, trusted `id_server`) before `create_room`, and are sent afterwards with
  `invite_user_by_threepid(..., max_total_seconds)` under the one ADR-0079 slot and `invite_deadline` of the remote
  invites; each call's timeouts are clamped to what is left of the deadline (ADR-0474). A failure leaves the room.
- `POST /rooms/{roomId}/report/{eventId}` and `POST /users/{userId}/report` go through `record_safety_report` and
  `ClientServerRuntime::safety_reports` (a `SafetyReportIndex`): never read `audit_log` (`load_audit_events_by_type_prefix`)
  on the request path to find a repeat. 20 a minute per user (`builtin_per_user`), 100 distinct a day (C26, ADR-0686).
- The caps on open identity validation sessions (`record_identity_validation_session`) are for each purpose (ADR-0973), and
  the per-client one is counted per `rate_limit_client_key`,
  never `req.remote_addr`: behind a proxy the raw peer is shared by every client (C10, ADR-0684).
- `GET /relations?recurse=true` walks at most 3 levels and offers at most 2048 events beyond the first level; it
  continues only through events that pass the filters and `HistoryVisibility` (ADR-0475). Keep both bounds.
  `sync::read_relations_page` chooses every `/relations` page from the relation index, from its start on, and ends it
  after `max_messages_events_examined` rows or 2 MiB; `prev_batch` and `recurse` have 2 MiB each besides (ADR-0990).
- `POST /upgrade` sends the tombstone, then moves the old room's aliases (`reassign_room_alias`) and tries to raise its
  `events_default` and `invite`, as the upgrader; the last step is best effort (ADR-0476).
  If the tombstone is refused (a power change raced `create_room`), the upgrader leaves the replacement room so it is
  abandoned, both room IDs are logged, and the refusal is returned unchanged (ADR-0534). `test_after_upgrade_room_created`
  is the test seam for that race.
- `POST /createRoom` refuses past `max_create_room_invites` or `max_create_room_initial_state` with
  `400 M_TOO_LARGE` before `create_room` is called (ADR-0316): `create_room` stores one event per entry under
  the lock.
- A client's device or key change goes through `record_shared_room_device_changes`: local observers only,
  deduplicated across rooms, one batch (ADR-0317). Never loop over a roster calling `record_device_list_change`;
  a federated room's roster is chosen by a remote server.
- A device removal (`DELETE /devices/{deviceId}`, `POST /delete_devices`, `POST /logout`, `POST /logout/all`, OAuth
  revocation and a replayed code) reads
  `remote_servers_for_user` before the removal, then calls `announce_deleted_devices` once with the devices that really
  went: one `m.device_list_update` with `deleted: true` per device and server, each on its own `allocate_sync_stream_id`
  position, enqueue only. A new path that deletes a device does the same. Account deactivation deletes none today.
- A user holds at most `device_count_limit` (200) devices and a device display name is at most
  `ClientApiLimits::max_device_display_name_bytes` (256) bytes (F-05, ADR-0582). `complete_login` and
  `login_local_user_by_id` refuse a NEW device ID past the count with 403 `M_FORBIDDEN` before any write, counting in the
  same pass that looks for the device (`scan_user_devices`); a held device always logs in. `POST /login`, `POST /register`
  and `PUT /devices/{deviceId}` answer a longer name `400 M_TOO_LARGE` before any write, measured in bytes, never
  truncated. A device-list announcement builds all of a user's EDUs with `federation::build_device_list_update_batch`
  (one `DeviceDisplayNames`, one key index; `PersistentStore::device_table_rows_examined` counts the rows read). Never call
  `build_device_list_update_content` per device in a loop: it scans both device tables each call.
- `POST /delete_devices` refuses a `devices` list of more than `device_count_limit` entries (repeats counted) with `400 M_INVALID_PARAM` before the password check, handles a repeated ID once, and `delete_local_device` looks the device up through `database::has_user_device` and `SessionTable::revoke_device`, never by scanning `devices` or `sessions` (run-3 C02, ADR-0669).
- A device ID is never a cross-signing key ID: `complete_login` and `login_local_user_by_id` (every device-creating
  path ends in one of them) refuse a match with 403 `M_FORBIDDEN`, and `POST /keys/device_signing/upload` refuses, before
  storing, a key whose ID is one of the uploader's device IDs (`cross_signing_upload_names_a_device`). A new path that
  creates a device goes through those two; a new path that stores a cross-signing key does the upload check.
- A fallback local event (ADR-0225) records the room's `current_state` as its state before, never the cited
  extremity's own state (ADR-0373, F-40): the extremity is picked by stream order and may predate a ban. Do not
  change `basis_for_new_event` to return the fork's state, or suppress only the diff in `store_event_with_bookkeeping`:
  the next single-extremity `recompute_current_state` writes the recorded group. A peer can reject such an event at
  step 5 when the sender's standing exists only on a retired tip: accepted in the ADR, not a bug to fix by recording the
  fork's state.
- `recompute_current_state` returns a `CurrentStateRecompute`, not a bool: `refused` (the extremities could not be
  resolved) is logged and is not success (ADR-0375, F-49). Extremities in one state group are resolved as one state,
  and `ingest_pdu_event` does not make an accepted event with no `state_key` a tip once the room holds
  `max_state_groups` of them (ADR-0374). An accepted event citing no current tip is not made a tip once its sender's
  server holds `max_state_tips_per_server` of the room's tips (`event_may_become_forward_extremity`, ADR-0602), and then
  writes no `current_state` row or membership. A server is charged only for its own events, so a ban or demotion from
  another server reaches resolution. Senders without power also share `max_unprivileged_state_tips` of the room's tips
  whatever their servers, but a sender who may ban or change the power levels (`RoomPowerJudge::holds_room_power`) is
  exempt from that joint cap and limited only by its own server's (ADR-0695): never let a limit that other servers can
  fill refuse a power holder. A new path that adds a tip for
  an inbound event asks the same question.
- `recompute_current_state` removes a key the resolution does not hold, except a row whose event has no state group and
  that no tip's state names (ADR-0615). `membership_changes` lists the membership rows it corrected: a caller applies each
  with `apply_membership_to_roster`, after the event's own membership. Pass the event's stream ordering, so `/sync` sees a
  corrected row.
- `recompute_current_state` and `store_event_with_bookkeeping` reuse the room's last resolved state while its distinct
  state groups are unchanged (`ResolvedStateMemo`, ADR-0600), and still apply it through the normal write path: never
  skip the write on a hit, since `current_state` has other writers. Reach the memo only with `runtime.mutex` held.
  Resolution is over all tips and is never folded into the previous result: it is not associative (ADR-0601).
- A path that records an inbound event's state passes `compute_state_before`'s `StateBeforeResult` to
  `record_event_state`, so the state before is kept as a group and remembered for its distinct prev groups
  (`StateBeforeMemo`, ADR-0694); a rejected or non-state event then adds no state rows. Never chain an event's
  after-state off its first prev_event's group when the state before was resolved.
- A read asks `recorded_state_before` for the state before an event with several `prev_events`, never
  `compute_state_before`: that parses the whole state after each of them and keeps the trees (ADR-0936). A client's read
  has a fallback for nullopt; federation resolves with a permit. Only `StateBookkeeping.cpp` reads meaning from the prefix
  of a group ID.
- A state group with the mark of a listed state (ADR-0917) is not the state before its event, not even a message's,
  unless it is the event's own stored resolution. A client's fallback (`state_entries_at_timeline_start`) gives such a
  group only as the room's own state corrects it: the one at the position of the answer, for a user who left the one at
  the leave. What decides is whether the room's event is in the timeline that is sent, not whether it is older: the user
  may not see it there. Never pass the group on as it is, and never correct a left room by the current state (ADR-0936).
- A local event's depth comes from `depth_after_prev_events` over the `prev_events` it was built on (ADR-0314).
  Never derive it from every row of a room: rejected rows keep the depth their sender chose.
- `GET /rooms/{roomId}/timestamp_to_event` and the federation `timestamp_to_event` provider seek the per-room
  time index of `EventTable` (`nearest_by_time`, ADR-0300) and offer at most `database::max_time_search_examined`
  (1000) events to the visibility filter; never replace the seek with a walk of the room's events. The federation
  provider takes `runtime.mutex` itself (the other federation read providers do not), because the index changes
  under that mutex.
- State lookups for ingestion and compose are the store's indexes (ADR-0325): `find_event_state_group`,
  `read_state_group_full_state` and `make_store_event_lookup` cost the rows they return. Never loop over
  `state_groups`, `state_group_state`, `event_state_groups` or `events` to find a key. A retained PDU is woken through
  `take_deferred_pdus_awaiting` (ADR-0326), never by searching the retained JSON, and the retry job reads
  `deferred_pdus` in place rather than copying it.
- `PUT /profile/{userId}/displayname|avatar_url` measures the serialised `{avatar_url, displayname}` object with the new value and refuses 64 KiB or more with `400 M_PROFILE_TOO_LARGE`; a non-empty non-MXC `avatar_url` (`media::mxc_uri_is_valid`) is `400 M_INVALID_PARAM`; an empty one clears it; a body without the key is `400 M_MISSING_PARAM` and a non-string value `400 M_INVALID_PARAM`, storing nothing (ADR-0406). The measured object is `profile_size_bytes`: `avatar_url`, `displayname` and the extended fields (`profiles.fields_json`, `m.tz` and custom keys, ADR-0478). A new stored profile field must be added to it.
- `/search` judges a room the user has left with `room_read_access_for` only when one of its
  events would be returned, so those scans stay bounded by the page (R16).
- `POST /search`, `POST /publicRooms` and `POST /user_directory/search` match their term with one
  `core::FoldedSubstringMatcher` built per request (linear in the text; never `std::search`, `find` or `string_view::find`
  on client text) and refuse a term over `core::max_search_term_bytes` (1024) with `400 M_TOO_LARGE` at parse time, before
  any work (ADR-0330). `/search` resolves `keys` to a bit mask and builds one `sync::PreparedRoomEventFilter` in
  `parse_search_request` (ADR-0332): never scan `filter.rooms`, `senders`, `types` or `keys` per event. A result's
  `context` exists only when the request had `event_context`, and comes from one `SearchRoomIndex` per page (ADR-0333)
  and the request's one `SearchContextReader` (ADR-0922; never walk a timeline for a result without it);
  never walk `store.events` per match. The user directory reads `store.users` once (`matching_directory_profiles`) and
  returns at most `max_user_directory_results` (100) users (ADR-0334).
- `expire_typing` groups the typing table by room in a fixed number of passes and hands each
  affected room its new typing list; it never rescans the table per expired room (R13).
- Sliding sync classifies `room_subscriptions` through one `sync::room_access_index` per request
  (ADR-0174).
- A user's push rules are evaluated for every event they receive. `PUT /pushrules/...` refuses a new
  rule past `max_push_rules_per_user` with `400 M_TOO_LARGE` and bounds each rule (ADR-0204);
  `m.push_rules` cannot be set through the account-data API (405).
- `GET /rooms/{roomId}/hierarchy` reads state through `database::find_current_state_event_id` and
  `for_each_room_state_row` (ADR-0344), as do `/room_summary` and the federation hierarchy, charges each event to one
  `ReadBudget` of `max_hierarchy_state_bytes` before the parse, and never keeps a parsed event (ADR-0902). A page ends
  at its limit, at the budget, or at `max_hierarchy_walk_visits` rooms over all pages (ADR-0345); its token is the path
  to the next room, each space whose links are read through a token is judged for the user first, and the token never
  holds the ID of a link not read yet. A row of a `/notifications` page is charged to `page_reads` before it is built,
  and the page ends when its `read` flag is not known (ADR-0923). Never filter `store.state` for one key or one room.
- Composing a local event (`compose_signed_event`, `build_auth_event_map`, `current_membership_of`) and `createRoom`'s
  remote-invite step read the room's state by key through `database::find_current_state_event_id` (run-3 C35): their
  cost under the lock is the keys the event names, never every room's state. `[create_room][state-index]` in
  `tests/integration/test_create_room_state_reads_flow.cpp` proves it with `state_rows_examined`.
- `GET /rooms/{roomId}/threads` aggregates by root ID in a hash map over `EventTable::walk_room_newest_first`, at
  most `max_thread_events_examined` events (ADR-0345); never walk `store.events` for one room. It asks
  `EventTable::relation_of` for a row's thread and never parses it for that; the visibility check of the children has
  2 MiB and the page has 2 MiB (ADR-0990).
- `GET /rooms/{roomId}/members` collects the state-backed members in a set (F-10). With `at` it judges the one event
  the position resolves to (`sync::state_anchor_event`) with `HistoryVisibility::can_see` and answers 403 when it is
  not visible (ADR-0414); it never judges the members one by one.
- The federation read providers wired by `wire_federation_callbacks_impl` (`backfill`, `event_query`, `state_query`,
  `state_ids_query`, `event_auth_query`, `missing_events_query`, `room_server_acl`, `room_version_resolver`,
  `directory_query`, `profile_query`, `device_keys_query`, `user_devices`) read main's store under `runtime.mutex`
  through `main_store_read_lock`, because the federation core calls them without it and every writer changes the store
  under it; `one_time_keys_claim`, which deletes the keys it hands out, takes `RuntimeLock` itself. A federation worker takes no lock there (`StoreReadGuard` guards its snapshot). A new
  provider that reads the store does the same, and none holds the lock across network I/O (C11, ADR-0711).
- `join_room` writes a federated join's answer in few transactions (ADR-0714): the auth chain in one, with `runtime.mutex`
  released around its commit (orderings reserved in `PendingStreamOrdering`s first, rows prepared before and applied after,
  under `RuntimeLockRelease{guard}`); the state array and the member rows in one each, with the lock held, because they write
  `current_state` and membership rows that a local send, an invite or a knock could also write. Release for them only after
  every such writer checks a per-room claim. Never commit an answer-sized loop of rows one by one.
- A resident's make_join, make_leave or make_knock template is claimed (`claim_membership_event_template`: our `origin`
  and `origin_server_ts`; its `event_id`, `unsigned`, `hashes` and `signatures` dropped, since signing adds to the
  signatures an event holds; ADR-0745) and then its
  content is rebuilt from an allow-list (`restrict_membership_template_content`): `membership`, and for a join the
  authorising user of another server. A `reason` or profile in the template is never signed as the user's; the user's own
  reason (knock) and profile (join) are added after. A join template naming a user of this server is refused (C18, ADR-0709).
- `broadcast_local_device_lists_to_remote_joiner` runs only when the joiner's server had no joined member in the room
  before the event (`joiner_server_already_in_room`, read before `apply_membership_to_roster`), and lists the local members
  with `RoomMembers::members_of_server`. Never scan `database.users` per roster member there (C32, ADR-0706).
- `GET /make_join` (the template provider) and `decide_restricted_join` read the create, join rules, power levels and the
  joiner's member event by `find_current_state_event_id`, a named room's local members by one `for_each_room_state_row`
  walk of that room, and events by `EventTable::find_in_room` (F-19, ADR-0367); `stored_room_version` reads the create
  row by the index. `RestrictedJoinDecision::work` counts what a decision read. Never filter `store.state` or walk
  `store.events` for one room or one key in this path; `[f19]` in `tests/unit/test_send_join_answer.cpp` shows the cost
  is the same with unrelated rooms present.
- `build_pending_push_deliveries` skips a deactivated recipient from a set of active users built once per call
  (`active_local_user_ids`, on the first recipient with a pusher; ADR-0411). Never call `asserted_user_is_active`
  per recipient there: it scans `database.users`.
- Push delivery's badge count (`counts.unread`, `count_push_badge`) runs per recipient per event.
  It walks `store.events.in_stream_order()` newest first, stops once every joined room is settled,
  visits at most `push_badge_row_budget` (10000) rows, and saturates at `push_badge_unread_cap`
  (1000) (ADR-0207); do not replace it with a per-room or unbounded count. Its setup walks each
  table a fixed number of times (`PushBadgeCount::table_walks`), whatever the number of rooms:
  nothing per room may walk a whole table.
  The badges of one event share a `PushBadgeBudget` (10000 rows, 16 calls; ADR-0608): pass the
  `badge_budget` built per event to every `push_badge_unread_count`; a recipient past it gets `nullopt` and
  its notification omits `unread` (never a made-up count, which would overwrite the client's real badge).
  Recipients draw from `push_badge_draw_start(stream_ordering, n)`, so the skipped ones rotate. Never give each recipient a budget of its own.
  Every rule evaluation of those badges draws from the budget's one `push::PushEvaluationBudget` (`PushBadgeBudget::glob`, 2^21 glob steps for the whole event, ADR-0722); when it is spent the walk ends `capped` and the row that spent it is not counted. A new evaluation in the badge path takes the same budget, never a fresh one.
  Every parse and text search of an event in the badge path is charged first to `PushBadgeBudget::reads` (2 MiB,
  ADR-0904), which keeps parsed events for the event's other recipients; once it refuses, the count is not sent. An
  operation that sends several events in one hold of `runtime.mutex` (`walk_rooms_for_profile`) lends one
  `PushBadgeBudget` to all its `send_event_as_user` calls.

### A profile change sends a fixed share, and a job sends the rest (F-11, ADR-0353)

`propagate_profile_change` sends to at most `profile_propagation_sends_per_request` rooms; the `profile-propagation`
`PeriodicJob` in `main.cpp` runs `propagate_queued_profile`, one hold of `runtime.mutex` per room. Both go through
`walk_rooms_for_profile`, which reads the profile and the user's membership in the hold that sends. Never queue a token or
an event body: the queue holds a user ID and a position, and the job sends through `send_event_as_user`.

A user's third change within `ProfileChangeWindows::window_ms` is only stored; the job sends it when the window ends,
with the presence update (ADR-0980). A new way to change what member events carry goes through
`propagate_profile_change`, never around the window. The job's pause comes from `profile_propagation_pause`: never
return a fixed one. Tests move the clock with `test_presence_clock_advance_ms`.

## A room's version comes from its create event, through one accessor (ADR-0179)

Read a stored room's version only through `stored_room_version` / `stored_room_version_policy`
(`StoredRoomVersion.hpp`), or `declared_room_version` for a create event in hand
(`stored_create_room_version` when what is in hand is the stored create event's JSON). A create event
without `room_version` is version 1, which has no policy: refuse the room on `nullptr`, never
substitute a default. The accessor never returns an empty string (an unusable declaration is version
1 too), because several parsers replace an empty version with `"12"`. Only a room with no stored
create (unknown here) may take a caller-chosen fallback, written as `value_or(...)` at the call
site. A federated join is refused unless the verified `m.room.create` declares the make_join
version.

`InboundPduEnvelope::room_version` is a claim until a create is stored: every receipt path falls back to "12" before then.
`ingest_pdu_event` takes its policy from `stored_room_version` once a create is stored and refuses an envelope naming another
version (ADR-0370). A PDU parked during a join is kept as received and verified afresh under the real version at the drain,
with `runtime.mutex` released (`pending_pdu_under_room_version`); never replay a queued envelope unchanged.

## Media upload boundary

`ClientServerRuntime.cpp` is responsible for:
1. Matching `/_matrix/media/v3/upload` and `/_matrix/client/v1/media/upload` (with and without `?filename=...`)
2. Extracting `Content-Type` header → `declared_mime`
3. Building `declared_mime|sniffed_mime|scanner_verdict|<body>` before calling `call_local()` —
   `sniffed_mime` from `media::sniff_mime_type()`, `scanner_verdict` from
   `media::content_matches_eicar_test_signature()` (see `src/media/AGENTS.md`)
3a. The clamd scan is not done here: it runs in `MediaService.cpp` once the user is authenticated, with the lock released (ADR-0565)
4. Mapping internal `202` (quarantined) responses to `200` toward the client with `content_uri`

## Key docs

- `docs/http-transport.md` — HTTP handling, TLS, rate limiting
- `docs/media-repository.md` — media upload/download flow
- `docs/auth-identity.md` — token validation and session flow

## Gate-L authorization rules (ADR-0626 to ADR-0631)

- `authenticated_user` and `authenticated_session` return `nullopt` for a deactivated account, so a token that revocation
  missed is an unknown token to every gate, `require_admin` included. A new gate that reads the user record after a token
  lookup does the same (ADR-0626).
- `exchange_third_party_invite` asks `invite_permission_blocks` for a local invitee before composing, like every other
  invite path. A new path that creates an invite for a local user does too.
- An asserted identity (a masquerade token) never holds server-administrator authority: not on the operator routes
  (ADR-0611), and not for the administrator's right to redact another local user's event. `send_event` computes the flag
  `sender_holds_admin_authority` with `authenticated_admin_user` and passes it to `send_event_as_user`, which never reads
  `LocalUser::admin` itself (ADR-0628, ADR-0887). `send_event_as_resolved_user` (delayed events) has no
  `via_appservice` parameter and never holds administrator authority. Every use of `LocalUser::admin` goes through
  `authenticated_admin_user` or `require_admin`, and both need a live TOTP step-up (ADR-0887); only `require_admin_identity`
  skips it, for the step-up route alone.
- `upgrade_room_options` copies `m.federate: false` and no other custom create property (ADR-0627).
- `commit_policy_rule_with_audit` / `commit_policy_rule_removal_with_audit` write a policy rule change, its `admin_actions` row and
  its audit row in one transaction, and only then `remember_local_audit` (C49, ADR-0687). Never write the audit row before the
  rule it describes, and never call `append_local_audit` for a rule change. `local_audit_row` builds the durable row.
- `set_local_user_moderation` and `deactivate_user_account` commit the state change with its audit row
  (`commit_user_account_state_with_audit`, `commit_user_deactivation_with_audit`) and only then `remember_local_audit`
  (ADR-0629). Do not return to `append_local_audit` after the write.
- `ingest_send_join_state` judges a `m.room.member` entry this server authored about one of its users with
  `judge_local_member_claim` (a remote sender's event, such as a ban, is always taken): it is taken only when this server holds no row for the user in the room or holds that very event as current. A refused entry is
  stored as an outlier, writes no `current_state` row and names no joined member, and the state group takes this server's
  current event for the key (ADR-0630). Never feed the raw snapshot to the state group.
- The `GET /mutual_rooms` token is `MutualRoomsToken.cpp`'s `<offset>.<keyed hash>`; verification is one hash and a
  constant-time comparison. Never search offsets (ADR-0631).

## Redactions (CSAZ-11)

`PUT /rooms/{roomId}/redact/{eventId}/{txnId}` builds an `m.room.redaction` and sends it through `send_event`, like
`PUT /send`; `send_event` runs `check_local_redaction` (own event, `redact` level, or server administrator over a
local user's event) before storing it, and `compose_signed_event` puts `redacts` where the room version keeps it.
`install_redaction_reconciler` makes the persistent store call `reconcile_redactions_for_event` after every event it
stores, so a new ingest path needs no extra call. It overwrites the target's JSON with the redacted form; do not add a
copy of the original content anywhere. A suspended user may redact only their own events (the handler enforces it, the
suspension gate lets the route through). A target this server does not hold is not a 404 (the spec has none): the
redaction is stored when the sender holds the room's `redact` level and is judged when the target arrives; below
that level it is 403. A target held in another room is `target_unknown` (404).

A redaction's authority comes from the state this server recorded, never from its own `auth_events` (ADR-0586):
`reconcile_redaction` needs `applies` for the state before it and for current state, and `check_local_redaction` uses
current state.

## Errcodes the status cannot name (CSAZ-9)

`error_code_for_status` maps a status to one errcode (400 is `M_UNKNOWN`). When a room operation refuses with a
specific Matrix errcode, set `OperationResult::errcode` (as `event_too_large_result()` does for `M_TOO_LARGE`);
`response_from_operation` / `response_from_room_operation` copy it into `LocalHttpResponse::errcode`, and the client
API's `error_code_for()` and `wrap()` return it. Do not encode an errcode into the reason text or a header.

## Event size limits (CSAZ-9)

`compose_signed_event` returns a `ComposeResult`. A caller that gets `ComposeFailure::too_large` answers
`event_too_large_result()` (`413 M_TOO_LARGE`, since 0.12.60; 400 before), never the 403 or 500 it uses for other failures. The limits are
checked on the signed canonical JSON, so do not add a cheaper pre-check on the request body in their place.

## Membership projection (CSAZ-6, DB-4, ADR-0126, ADR-0149)

`persist_composed_event` projects every `m.room.member` event it stores (`local_membership_projection` and
`finish_local_membership`: the `memberships` row, `LocalRoom.members`, device-list share changes, invite
metadata). A new membership path stores its event through `persist_composed_event` and does not touch those
itself; projecting twice allocates a second stream ordering and duplicates device-list changes.
A membership learned over federation (the membership acceptor, `ingest_pdu_event`) is applied to the live
roster with `apply_membership_to_roster`, the same call `finish_local_membership` ends with, so the
device-list `changed`/`left` rows follow; never edit `LocalRoom::members` for a membership change.

`persist_composed_event` returns a `PersistOutcome` (ADR-0535): `not_stored` is the only value a caller answers with an
error. `stored_bookkeeping_failed` means the event committed but the roster or device-list step after it failed (logged
as `event.persist.failed` with the event ID); the caller still federates, notifies and answers success. Compare with
`== PersistOutcome::not_stored`, never treat the value as a bool.

The `memberships` row and invite change are never written in a transaction of their own after the event: pass
a `database::MembershipProjection` to `store_event_with_state` / `prepare_store_event_with_state` (or
`store_local_event`, or `store_event_with_bookkeeping` for a federated join), so they commit with the event and its
`current_state` row. An event this server places itself commits with all of its bookkeeping (state group, mapping,
forward extremities, resulting current state) in that one transaction (ADR-0228); do not add a write after it that a
500 could leave behind. A membership change with no
event stored here (a federated leave, `/invite` for a room whose state this server holds) uses
`store_membership_projection`. Writing the row separately is how a ban became durable while the row still
said `join` (DB-4). Hydration reconciles the rows from current state before building the roster.

## Gates that stand for a state event (CSAZ-12, ADR-0127)

When a client endpoint's action is, or advertises, a state event (`/upgrade` sends `m.room.tombstone`; directory
visibility and aliases stand for `m.room.canonical_alias`), refuse it up front with `may_send_state_event()` for that
event type, before anything is created. Membership alone is not enough. Alias `PUT` validates with
`auth::room_alias_is_valid` and requires this server's domain; `DELETE` allows the alias's recorded creator.

## A room's events are in the event table only (ADR-0342, ADR-0442)

`LocalRoom` has no list of events. Read a room's events, and take an event ID, from `PersistentStore::events` or the
room's forward extremities (`last_known_event_id` in `ClientServerRuntime.cpp` is the model). A redacted event is served
from the table's redacted JSON; do not add a second copy.

## Delayed events (ADR-0823 to ADR-0826)

`DelayedEvents.cpp` schedules, manages, looks up and sends an event a user asked to have sent later; the routes (the
next layer) only parse a request and call it. Invariants a change must keep:

- **The mark is owned by `SendMark` (RAII).** It is cleared on every path, an exception included. The job's send is
  caught whole (a job item has no dispatch backstop, and an unrecorded attempt would be repeated every few seconds): it
  is recorded `failed` 500 `M_UNKNOWN`. The `send` action does not catch: the exception reaches the backstop (500) and
  the row stays scheduled.
- **One sender at a time, marked.** A send takes `runtime.mutex` for one event, marks the row as being sent
  (`DelayedEventTable::mark_being_sent`, memory only) before `send_event_as_resolved_user`, and finalising clears the
  mark. A marked row is offered by nobody: restart, cancel and send answer 409 "being sent". The job sends AT MOST ONE event
  a run, in one hold, and returns `delayed_events_pace` (5 ms) when another is already due, so the lock is free between
  sends as in the profile propagation job (ADR-0353); it never returns 0, and it checks its `StopFlag` before the send. `PeriodicJob` counts its sleep from the body's
  return, so `main.cpp` runs `run_delayed_events_job`, which takes the time the run took (mostly waiting for the lock)
  off the wait with `delayed_events_wait_after`; never put `send_due_delayed_events` straight in the job.
  A record the store refuses, or that throws (`delayed_event.finalise_commit_failed`, `outcome` `exception`, the type
  only), leaves the row marked, so it is never sent again by that process (the next start sends it once more); never
  clear the mark to retry.
- **Never early.** The job sends only a row whose `delayed_event_due_ms` is at or before the `now_ms` it was given,
  re-read under the lock it sends under. "Now" is `delayed_event_now_ms` (production and handlers) or the job's
  parameter (tests); never read the clock anywhere else, and never sleep in a test.
- **Authorised when sent.** The send is the ordinary `send_event_as_user`, so the room's auth rules judge the event
  against the state NOW, after the account check (unknown or deactivated 403 `M_USER_DEACTIVATED`, locked 401
  `M_USER_LOCKED`, suspended 403 `M_USER_SUSPENDED`) and the send-time rate limit (`RateLimitEngine::check` with an empty
  address bucket, and the user bucket and policy target an ordinary PUT of that event would have). Any failure of
  the job's send is recorded `failed` with the standard error object and is never retried. A failed `send` action
  returns the send's own result and leaves the row scheduled, timer unchanged. Never add a copy of a send-path check;
  call the shared function.
- **No `origin_server_ts` and no `client_txn_ids` row** for a delayed event: it is stamped when it is sent and carries
  no `unsigned.transaction_id`. `unsigned.delay_id` (and the unstable name) is added by `ViewerEventUnsigned` for the
  scheduling user only, by one `find_sent_by_event_id`.
- **Every path that deactivates an account deletes its rows** (`delete_delayed_events_of_user`, in
  `deactivate_user_account`, a failure logged and not fatal). Logout and device deletion do not. A new path that closes
  an account does it too.
- **Lookup is by `find_owned` only**, and an unknown, another user's, empty or over-long ID is the one 404 `M_NOT_FOUND`
  "Delayed event not found.", byte for byte.
- **Logging** is under `delayed_events` (`delayed_event.scheduled`, `.restarted`, `.cancelled`, `.sent`, `.failed`,
  `.finalise_commit_failed`, and `.prune_failed`, a warning with no row fields) with `delay_id`, `user_id`, `room_id`,
  `event_type`, and `event_id`, `status`, `errcode`, and for an exception in the job's send `type` (never `what()`),
  where they apply. NEVER log `content_json` or a state key (a call-membership state key holds a device ID).
- `send_event_as_user`'s room and membership refusal is `room_send_refusal`, and its power refusal
  `event_authorization_refusal`, both shared with the schedule-time check; change them, not a copy.

The routes (`ClientServerRuntime.cpp`, ADR-0823) only parse a request and call the service. Rules a change must keep:

- **The delayed branch of `/send` and `/state` comes first and never falls through.** A `PUT .../send/{eventType}/{txnId}`
  or `PUT .../state/{eventType}[/{stateKey}]` that carries `org.matrix.msc4140.delay` (`delay_query_of`: the name is
  percent-decoded too) is answered by `delayed_query_form` before the idempotency lookup, `?ts=` and anything that could
  send. A repeated, empty or non-digit value, `0`, or one over 64 bits is `400 M_INVALID_PARAM`; a disabled server is
  `403 M_FORBIDDEN` first. No error of such a request may reach the ordinary send.
- **Every other route that sends a room event from the caller's body** (`POST .../send`, `PUT .../redact/...`) answers a
  request carrying the parameter `400 M_INVALID_PARAM` through `delay_parameter_refusal`, before anything is sent and
  whether or not the feature is on; a new such route calls it too.
- **The dedicated routes (S1, S2) are matched before the room routes**, whose `/send/` and `/state/` markers would
  otherwise find them inside the path. Disabled is answered before any body error (`delayed_events_disabled_refusal`
  calls the service with an empty request, so the text is written once); then `parse_delayed_schedule_body`.
- **One helper maps every answer**: `delayed_event_answer`. Success is the route's body; a failure goes through
  `room_operation_response` (the function the local router's `/send` answer uses, exported in `LocalHttpRouter.hpp`)
  and `error_code_for`, with `retry_after_ms` through `dispatch_err`. A route never writes an errcode of its own, so a
  failed `send` action answers what `PUT /send` would have.
- **The 404 for an unknown or another user's ID is the service's, byte for byte, on every management and lookup
  route** (M1, M2, M3, G1, G2). A route answers it with nothing added: no header, no body member.
- **M1 and M2 ignore the body.** An empty body, `{}` and unknown members pass; a body that is not JSON is the
  dispatcher's `M_NOT_JSON` before the route (the gate skips an empty or all-whitespace body). M3 (unstable only) needs a
  JSON object with a string `action`. `POST /v1/delayed_events/{id}` is no route: 405 `M_UNRECOGNIZED` after
  authentication, like any served path with another method. The listing `GET .../delayed_events` is unmatched: 404.
- **Templates**: `normalized_target` gives S1 and S2 `.../rooms/{roomId}/delayed_event/{eventType}/{txnId}` and each
  prefix `.../delayed_events/{delayId}` and `.../{delayId}/{send|cancel|restart}`; the action stays literal, so any
  other last segment is unmatched (404 before authentication). Each template has a row in the HTTP-3 scenario "gives
  every implemented dynamic client route its own coalesced bucket", and the built-in limits in
  `default_client_rate_limit_config` (ADR-0826) are keyed on them; a built-in per-user key also needs its
  `client_rate_limits.per_user.` line in `tests/complement/merovingian.conf.template`.
- `/versions` flags and `/capabilities` entries read `rt.limits.delayed_events_enabled`,
  `max_delayed_event_delay_ms` and `max_scheduled_delayed_events_per_user`; disabled is false and zeros.

## Sticky events (ADR-0853, ADR-0854)

- **The parameter is read by `sticky_query_of` (either name, name and value percent-decoded) and never falls through.**
  `PUT .../send/...` validates it (`sticky_query_refusal`: disabled 403 `M_FORBIDDEN`, anything but one whole number of
  1 to 2^53-1 under one name 400 `M_INVALID_PARAM`) before the client transaction lookup and hands the duration on as
  `LocalHttpRequest::sticky` (a `StickySendOptions`, set only by the dispatcher, never read from the wire), which
  `send_event` passes through `send_event_as_user` to `compose_signed_event`. Never let a client's top-level keys
  into a composed event. The delayed branch (`delayed_query_form`) and the dedicated routes read the same parameter
  and store it in `PersistentDelayedEvent::sticky_duration_ms`; `attempt_send` sends the row through the same path.
- **Every other route that sends from the caller's body** (`PUT .../state/...` in every form, `POST .../send`,
  `PUT .../redact/...`) answers the parameter `400 M_INVALID_PARAM` through `sticky_parameter_refusal`, whether or not the
  feature is on; a new such route calls it too.
- **The row is written in the hold that stores the event** (`send_event_as_user`, right after `persist_composed_event`)
  by `record_sticky_event_of_pdu`, with the event clock's reading as the received time. An outcome that is not
  `recorded` is logged as `sticky_event.record_failed` (room and event ID only) and never fails the send. Each of its
  `other_rooms` (a room where the sender cap expired the sender's row) gets `notify_room_changed`, here and in
  federation ingest, so the worker's snapshot of that room drops the row (ADR-0862). A redaction applied to the target
  deletes the row in `reconcile_redaction` (`RedactionService.cpp`), the one place a local or a federated redaction
  takes effect.
- **Serving** is `database::attach_sticky_remaining`, called by `client_event_with_id` after `attach_redacted_because`,
  so every endpoint that serializes an event through it carries `unsigned.sticky_duration_remaining_ms` and
  `unsigned.msc4354_sticky_duration_ttl_ms`. A path that builds an event's client form another way (sliding sync's
  `client_event_value` does) must call it too. "Now" is `database::sticky_clock_now_ms`, which tests move through
  `PersistentStore::test_sticky_clock_ms`.
- **A federated PDU is recorded in `ingest_pdu_event_locked`, in the main process, after it is accepted and stored**
  (`record_sticky_event_of_accepted_pdu`, with the room stripe and `runtime.mutex` held, so the same lock order as the
  rest of ingestion, ADR-0848). Only `ReceiptOutcome::accepted`, only an event with no `state_key`, only while
  `server.sticky_events.enabled`; the received time is `sticky_clock_now_ms` read there, never a sender's time, and the
  stored JSON is read back so an event a redaction already reached is judged redacted. A rejected, soft-failed or
  outlier event gets no row, and an event stored by any other path (`verify_and_store_backfilled_event`, which stores
  `outlier`, `soft_failed` or `rejected`; send_join state; the membership acceptor, state events only) never does:
  a stored copy is answered `already_stored` and never judged again (an outlier its own server delivers excepted,
  ADR-0919), so a backfilled event is never recorded later. The
  federation worker decides nothing and the relay envelope carries no sticky field. The per-sender and per-room caps
  apply to a remote sender (ADR-0857). A false return is logged as `sticky_event.record_failed` (room and event ID
  only).
- **A server that newly joins gets our own sticky events**: `broadcast_local_device_lists_to_remote_joiner` calls
  `push_local_sticky_events_to_server` after the device lists, so it runs at every call site that sends a joiner our
  device lists, under the same guard (`joiner_server_already_in_room`, read before the roster changes) and the same locks
  (`runtime.mutex`, and the room stripe on the PDU path). It only enqueues. It sends the PDUs of unexpired rows whose
  sender is a user of this server, ordered by (expiry, event ID), each as the stored JSON, to that server alone; it
  refuses a server the operator's federation policy or the room's `m.room.server_acl` denies, and sends nothing while
  the feature is off. Never relay another server's sticky event, and never send them to a server already in the room.
  The settings are read from `runtime.config.server().sticky_events`, as `HomeserverRuntime` has no `limits`.

## Typing expiry (R13, ADR-0199)

Sending a message does not end the sender's typing (ADR-0298): typing ends only on the client's
`typing: false`, the timeout, or the expiry job. Do not add a clear-on-send path.

Other servers are told when a local user starts or stops, and every `typing_announcement_interval` while a client repeats
`typing: true`, because they forget it by themselves (`announced_at`, ADR-0962).

Every path that sets a typing entry to `typing: true` sets its `expires_at`: the client's
`timeout` (default `default_typing_timeout`, at most `max_typing_timeout`), or
`federation_typing_timeout` from an inbound EDU. `expire_typing_notifications` removes expired
entries, advances the typing stream positions of the rooms (one commit) and sends `typing: false` for local users; it
runs on the "typing-expiry" `PeriodicJob` in `main.cpp`. A new path that adds a typing entry must
set `expires_at`, or it never expires, and call `wake_typing_expiry` so an earlier deadline than the
job's current sleep is not missed. The inbound typing case of `edu_sink` ignores (accepts, changes nothing) an EDU
for a user not joined to the room or from a server the room's ACL denies, checked there as well as in the dispatcher
because a worker relay carries content the worker chose (F-55); at `max_inbound_typing_entries` it evicts the oldest
remote entry only, and drops the new one if none is remote (ADR-0386). Every read and write of `typing_users` holds `runtime.mutex`:
the federation EDU sink runs without it and takes it itself in the typing case. Every other EDU case
that reads or writes store state (receipts, presence, device lists) or reads the visible stream
position takes it the same way; `enqueue_direct_to_device_messages` takes it itself.

## Receipts and read markers name an event ID by shape and size (F-53, ADR-0385)

`POST .../receipt/{receiptType}/{eventId}` and `POST .../read_markers` answer 400 `M_INVALID_PARAM` for an event ID (and
for each of `m.read`, `m.fully_read`, `m.read.private`) that `events::event_id_is_acceptable_in_receipt` refuses, before
anything is stored; `read_markers` judges every value before it stores one. The inbound `m.receipt` EDU sink ignores such
an `event_ids[0]`, and `database::store_receipt` refuses an `event_id` or `thread_id` over 255 bytes. None asks whether the
event exists: the spec has no such error. Do not swap the helper for `events::event_id_is_valid`, which lacks a version 3
event ID's `+` and `/`.

## Presence

Every presence row is written through `record_presence` or, for more than one, `record_presence_batch` (they stamp
`observed_at_ms`, store in one commit, then tell appservices; never call the first in a loop, ADR-0958) and every entry point checks `presence_enabled` first: a path that stores or sends presence
without that check ignores `presence.enabled=false`. Rules:

- `GET /presence/{userId}/status` answers 403 for a user the caller shares no joined room with, whether or
  not the user exists; never 404 for a missing user (account enumeration).
- A `/sync` changes presence only on a change of state (`apply_sync_presence`), and only a change is sent
  to other servers (`broadcast_presence_edu`); a sync loop must never cost a row, a stream position or an
  EDU per poll.
- Each device's `set_presence` is noted in `HomeserverRuntime::presence_tracker` (`AccountPresenceTracker`, ADR-0875):
  a device that asked for `online` in the last 5 minutes holds the account online, so a sync asking for `unavailable`
  then changes nothing and never raises the account; `offline` forgets the device. The idle sweep prunes the table.
- A change of an account's presence starts a 5 s window in which no other change is kept (ADR-0876): a sync's is
  dropped, a `PUT /presence` is 429 (`set_presence` returns `PresenceWrite`). Judge and note it under `runtime.mutex`
  with the write, and keep the first change, never the last. The idle sweep and the profile propagation are not
  limited. A new path that changes a local user's presence state is limited the same way. A parked poll's rerun
  (`ClientServerDispatchOptions::sync_rerun`) never applies `set_presence` again, or a dropped change would be kept
  once the window ends. Tests move the clock with `test_presence_clock_advance_ms`, never with a sleep. A change
  refused because the tracker is full (`is_full_for`) calls `note_full_refusal`, and every path that uses the tracker
  ends with `report_presence_tracker_saturation`, which logs the rate-limited `presence.tracker.full` warning of
  refusals and evictions (`apply_sync_presence` does it once, after `judge_sync_presence`); a new path does too.
- A classic `/sync` whose only news is the caller's own presence row waits on (`only_own_presence_since`, ADR-0873):
  never wake a poll for what its response does not send.
- `accept_inbound_presence` binds `user_id` to the sending origin, bounds the entries it looks at, and keeps
  only users who share a joined room with a local user (one pass over the memberships per EDU). A new field
  accepted from the EDU needs a bound. The last entry of a user counts, and an entry that says what is stored is not
  written: only its last activity is kept, in memory (`presence_differs`, ADR-0958), judged against that of the stored
  row (`stored_active_at_ms`). It wakes the sync notifier itself, and only when it stored a row: a caller never does.
- A local user who is `online` and has been inactive over `presence_idle_timeout_ms` (5 minutes) is set `unavailable`
  by `expire_idle_presence`, run every `presence_idle_sweep_interval` (30 s) by the `presence-idle` `PeriodicJob`
  (`run_presence_idle_sweep` in `ClientServerRuntime.cpp`: it takes `runtime.mutex` for one pass, queues the EDUs, makes no
  network call). It touches only local `online` rows, at most `presence_idle_max_per_pass` per pass, and starts the clock of a row with no `observed_at_ms`; nothing sets a user `offline`. A stored non-state message from a local user calls `note_local_message_activity` (in memory, no EDU). Sliding sync reads `set_presence` from the body or the URL (ADR-0495).
- Presence in `/sync` is built by `build_sync_presence_events`, which also sends a user's presence once to
  someone who started sharing a room with them since the token, whatever its stream position: the row's own
  position is older than the token.

## Appservice delivery (R01, ADR-0163)

A request never sends to an appservice. `enqueue_appservice_delivery` writes `appservice_outbox` rows (interest decided
at event time) and calls `HomeserverRuntime::appservice_delivery_wake`; `drain_appservice_queues` is the only sender,
called from one `PeriodicJob` thread (or directly by a test), never with `runtime.mutex` held by the caller. Do not
add an "already delivered" check to the enqueue: stream orderings commit out of order across rooms, and the outbox
primary key is the only dedupe. A transaction's ID and event are written to the cursor before the send; do not
rebuild a transaction from anything but its stored event. Clear the wake hook under `runtime.mutex` before stopping
the job.

- **Every stored event is queued once, by the code that stored it.** `queue_event_for_appservices` (RoomService.cpp)
  wraps `enqueue_appservice_delivery` and passes the `state_key` of a membership event as `member_event_target` (R07).
  Send, each membership transition, the third-party invite made on join, federation PDUs, the `membership_acceptor`
  (an accepted remote `send_join`, `send_leave` or `send_knock`, never a rejected or soft-failed one, F-51) and
  `createRoom` all call it.
  The federation `/invite` handler, for a room this server is not in, stores the invite as an outlier with no
  `LocalRoom` and calls the `room_id` overload of `enqueue_appservice_delivery` with the invitee as target: no
  transaction will bring that event again, so it is the only chance an appservice has to see its user invited.
  `createRoom` collects what it stores in a `CreatedEventQueue` whose destructor queues the events, so every exit path
  queues them and the room's alias exists when interest is judged. A new path that stores a client-visible event
  must call it too.
- **A queue is capped** (`appservice.max_queued_events`, ADR-0191): the newest event is refused, counted in
  `appservice_outbox_dropped`, and the first refusal and every thousandth is logged at warning level and audited
  (`appservice.outbox.full`). Do not evict the oldest row; it may be the transaction on the cursor.
- **Ephemeral data** (`AppserviceEphemeral.cpp`, ADR-0190) is in memory only: `queue_appservice_typing` (called from
  `update_room_typing_stream_id_if_changed`), `queue_appservice_receipt` and `queue_appservice_presence` (called after
  the store write, local and federated) coalesce by key into `HomeserverRuntime::appservice_ephemeral`, bounded per
  appservice. The drainer attaches up to 100 items to the next transaction and keeps them in
  `appservice_pending_ephemeral` so a retry under the same ID carries the same items. Only a freshly built transaction
  takes queued items: a retry whose first attempt carried none carries none. With no event queued it sends an
  events-free transaction whose ID comes from `next_txn_id`. Never persist it and never queue it for `url: null`.
- **Ping and the network directory** (`ClientServerRuntime.cpp`) act on the appservice named by the masquerade token
  (`decode_masquerade_token`), never on a path parameter alone: `POST /_matrix/client/v1/appservice/{appserviceId}/ping`
  and `PUT /_matrix/client/v3/directory/list/appservice/{networkId}/{roomId}` answer `403 M_FORBIDDEN` to a token that
  is not an appservice's. The ping holds an ADR-0079 slot and releases `runtime.mutex` for the call. The directory
  entry needs a protocol the registration declares and a room the appservice is interested in; it is persisted
  (`appservice_directory`, ADR-0192).

## Room rosters and the room list (ADR-0496)

`LocalRoom::members` is a `RoomMembers`: write it only with `add` / `remove` / `clear` (the `push_back` and `emplace_back` forms call `add`), and ask `contains`, never a scan. `find_local_room` (and `find_room` in `RoomService.cpp`, which calls it) answers from a position index over `LocalDatabase::rooms` that it verifies, and settles a miss by a scan, so code and tests may still edit `rooms` directly. The index is a `RoomPositionIndex` (`LocalDatabase::room_positions`) with its own mutex, so a lookup is safe without `runtime.mutex`; a copy or move of the database starts it empty (ADR-0521).
