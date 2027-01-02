Changes from 1.0.0, the first production release, onwards; the format is set out in `docs/versioning.md`
([ADR-0741](docs/adr/0741-each-changelog-version-has-features-security-fixes-bug-fixes-and-release-notes.md)).
Changes before 1.0.0 are in [CHANGELOG-pre-release.md](CHANGELOG-pre-release.md), which is no longer added to
([ADR-0740](docs/adr/0740-the-changelog-starts-at-1-0-0-and-the-pre-release-entries-are-a-frozen-record.md)).

# Version 1.1.3

## Features

* MatrixRTC calls on LiveKit need no `lk-jwt-service`: `POST .../rtc/livekit/get_token` (MSC4195) issues tokens to
  joined users; `server.rtc.livekit.url`, `api_url`, `api_key` and `api_secret_file` turn it on (ADR-0829, ADR-0830).
* A token for another server's SFU is relayed to it over federation, and other servers' joined users get subscribe-only
  tokens for this server's SFU, judged by the main process and refused to a server the room's ACL denies (ADR-0831).
* `delegate_delayed_leave` (MSC4195): this server sends a caller's delayed leave once LiveKit no longer shows them,
  checked every 30 s and sooner on LiveKit's signed webhook, kept across restarts (ADR-0832, ADR-0833).
* A branch no longer bumps the version: it changes only when the owner asks, and a change adds its bullets to the
  newest version's entry here (ADR-0835).
* A pull request runs a core CI gate (Ubuntu, FreeBSD and the analyses); the other platforms and every package run
  in the merge queue before a merge, as skipped checks on the pull request (ADR-0840).
* A new push to a pull request cancels the runs for its previous head; other events are never cancelled (ADR-0842).
* The integration tests run as four parallel Catch2 shards, with `[postgresql]` and `[serial]` scenarios kept apart
  and a check that the shards together run every scenario once (ADR-0845).
* CI workflows can be started by hand on a branch with no pull request (`workflow_dispatch`) (ADR-0841).
* Sticky events (MSC4354): `PUT /send` and delayed events take `org.matrix.msc4354.sticky_duration_ms` (or
  `sticky_duration_ms`), sticky for up to an hour; `/versions` lists `org.matrix.msc4354` (ADR-0853).
* `/sync` serves every unexpired sticky event in `sticky` and `msc4354_sticky`, sliding sync in the `sticky_events`
  extension (MSC4480), each once per connection (ADR-0855, ADR-0857, ADR-0858).
* Every joined user and server may read an unexpired sticky event on any endpoint, whatever the room's history
  visibility (MSC4354); the federation worker gets the sticky rows in its room snapshots (ADR-0858).
* Sliding sync sends sticky senders' member events with lazy-loaded members, and the extension reads MSC4508's `lists`
  and `rooms` scope; an event that expires mid-request is left out (ADR-0858).
* Sliding sync's `typing` and `receipts` extensions read MSC4508's `lists` and `rooms` as `sticky_events` does; a room
  named in `rooms` without a subscription is no longer served (ADR-0861).
* A server that joins a room is sent this server's unexpired sticky events in it, and accepted sticky events from other
  servers are served like local ones (ADR-0856).
* `server.sticky_events.enabled` (on), `max_per_sender` (60) and `max_per_room` (1000) configure them; migration 005
  adds `sticky_events` and `delayed_event_sticky_durations` (ADR-0854, ADR-0857).
* The Linux packages set up a LiveKit SFU you install beside the server: a `merovingian-livekit` account and disabled
  service, `merovingian-livekit-setup` for the shared key, and `livekit.yaml.example` (ADR-0860).
* Sliding sync lists hold invited rooms (`invite_state` only, sorted by the invite's position), and a new invite a
  list or room subscription could hold ends a waiting long poll at once; one already sent never does (ADR-0864).
* Sliding sync reads the MSC4186 request forms beside the older ones: `required_state` objects, `range`, and the
  `is_invited`, `spaces`, `tags` and `not_tags` filters; at most 100 lists and 100 room subscriptions (ADR-0865).
* Sliding sync rooms carry `bump_stamp`, `membership`, `lists` and `stripped_state`, a removed name or avatar is `null`,
  heroes are sent whenever a room has no name, and a change of `is_dm` resends the room (ADR-0865).
* Sliding sync lists hold the rooms a user knocked on, was kicked or banned from, or left after the connection was
  sent them, each read only as of the departure (MSC4186 "Lists", ADR-0867).
* A sliding sync `pos` works as `from` / `to` in `/messages`, `/relations` and `/keys/changes` (ADR-0866).
* The sliding sync extensions answer under the MSC-prefixed names too (MSC4508, MSC4538, MSC4543, MSC4548, MSC4551),
  which `/versions` lists (ADR-0865).
* The account_data extension follows its `lists` and `rooms` scope, whatever the user's membership; receipts send a
  room's initial receipts on entering scope and those on a new timeline (MSC4548, MSC4551, ADR-0865).
* `GET /voip/turnServer` logs under its own `turn` module, set with `log_modules.turn`: credentials issued (info),
  unavailable (error) and no TURN configured (debug), with the user ID and never a credential (ADR-0871).
* Tests set a log module's level through one shared helper, `tests/support/ModuleLogLevel.hpp`, instead of a copy per
  file; the security coding rules state the TURN logging rule and why the username is withheld.
* The documentation site uses OMG Software's outlined-toggle brand: switch orange and charcoal, the G knob,
  and Merovingian's project icon, copied from the brand package with only line endings changed (ADR-0878).
* CASA v2.1.1 (OWASP ASVS 4.0.3) is the security minimum: `docs/casa-requirements.md` gives each requirement's status,
  evidence and gaps; `casa-requirements-tooling` needs a repository file as evidence in each row (ADR-0879).
* `casa-requirements-tooling` also reports a gap-list row with no requirement numbers, a missing `security/` path and
  a root-level evidence file whose extension is misspelt, such as `.ymll`, but not one whose case differs (ADR-0879).
* The user manual's Cloudflare example routes to nginx on `:443` and `:8448` and requires Always Use HTTPS; its proxy
  smoke test checks each public port refuses TLS 1.2, fails a port silent for 10 seconds and exits non-zero on failure.
* A pull request's author checks it against CASA first and names the requirements it touches; a change may not erode
  one, a failure blocks it, and `CONTRIBUTING.md` and a pull request template set this out (ADR-0879).
* A CASA requirement met but for one case the owner agreed to has the status Exception and an entry in the new
  exception list; 4.1.1 and 7.1.1 are Exceptions E1 and E2, and adding or widening one needs the owner (ADR-0892).
* `casa-requirements-tooling` holds the exception list to the Exception rows, needs an ADR in each entry, and
  reports any entry it cannot read, such as a list item or a row that starts with the header's word (ADR-0892).
* TLS 1.3 is the minimum on every TLS connection, and every reverse-proxy example now accepts TLS 1.3 only; the
  documented cleartext exceptions, such as `appservice.allow_cleartext_hosts`, stay (ADR-0880, ADR-0881).
* The thumbnail worker's path comes only from the build, never from a request (ADR-0993), and CASA row 5.1.9 says how
  each worker is really started.
* Operator routes `GET`, `POST /_merovingian/admin/registration_tokens` and `DELETE …/{tokenId}` list, mint and revoke
  registration tokens; a token may carry a use limit, and minting and revoking are audited (ADR-0886).
* The testing standards say that a test never reports an unmet precondition with `SUCCEED` or `WARN` and a `return`,
  which Catch2 counts as a pass that the skip gate cannot see (ADR-0546).

## Security Fixes

* Clients that do not read their responses no longer hold the threads for requests, long-polls and remote media. Such
  responses wait without a thread, at most 512 MiB together, and one that is not read for 30 s is dropped (ADR-0970).
* A client that closes its TLS connection abruptly, or sends a broken record, no longer makes the server drop other
  clients' connections on the same thread (ADR-0971). Builds with OpenSSL 4 were not affected.
* An account that is both locked and suspended is refused as a locked one at every sign-in and on the account page,
  whichever flag was set last; the account page changes the password of an active account only.
* A suspended user is refused by the join itself, not only by the path of the request, and may redact an event of their
  own only in the room it is in.
* The manual's PostgreSQL setup creates the password file owner-only before the password goes in (ADR-0972). If you used
  the old commands on a host with other local accounts, change that password.
* A gap may now be filled by the retry job: at most 8 recoveries run at once, one per domain, and the PDUs of one
  `/send` share one `backfill.timeout`, so one sender cannot hold the request threads (ADR-0949).
* A key server holds a recovery at most 3 s and is then asked outside it; while others ask too, one sending domain has
  at most half of the key lookups that all recoveries share (ADR-0949).
* Such a later lookup waits as long as any other for `.well-known` and again for the key, so the events of slow servers
  are kept (ADR-0941).
* The federation worker runs the fetches of a recovery on a pool of their own, so a `/send` that waits for them cannot
  keep them from starting (ADR-0950).
* Retained PDUs are retried four at a time, in turns of the sending domains; only the server that did not answer is
  paused (ADR-0896).
* Up to 500 PDUs a room, 2,000 in all and 32 MiB are retained; at a limit the domain that holds most gives way, and the
  server of an event's sender takes it over from another (ADR-0896).
* An answer with a room's state is chosen under the runtime lock and written without it: a first `/sync` of 18 MB grew
  the server by 691 MiB, and now by 41 MiB (ADR-0936).
* An invite and a knock parse only the events they show of a room's state, not the whole state (ADR-0936).
* `/sync` and federation `/state` read the recorded state before a merge event; resolving it again took up to 1.2 GiB
  for an answer of 5 KB (ADR-0936).
* The server and the federation worker no longer keep the memory of large documents that they have read. On glibc that
  could be more than 1 GiB on a server with four processors, outside every limit (ADR-0911).
* A join over federation holds its place in the limit on calls to other servers to its end, and has one deadline. One
  client could take every request thread with joins to servers that never answer (ADR-0927).
* Remote joins, knocks and leaves are also limited by account, not only by address. A few places are kept for leaves and
  rejected invites, so stalled joins cannot keep a user in a room (ADR-0927).
* A join fetches the keys it depends on first, then those of the room's settings, so a room with many slow servers can
  be joined and keeps its encryption and server ACL (ADR-0927).
* A join frees the other server's answer, up to 64 MiB of text, before it verifies the events in it.
* Finding a server and the request to it share one time limit. A call could take twice its limit (ADR-0928).
* Events that arrive during a join share one time for the recovery of missing history (ADR-0929).
* A user's account data holds at most 8 MiB and their key backups 256 MiB, in all rooms and versions together. One user
  could store 250 MiB and 8 GiB of rows that the server keeps in memory (ADR-0931).
* Account data and key backups are answered from their text, and no longer with every other request waiting. One full
  backup took 1.9 GiB and stopped the server for 7 s (ADR-0932).
* Answers with such data share a limited amount of memory. One more is answered with `429` and a time to wait, and a
  sync refused in this way no longer shows the user as online (ADR-0932).
* A request that finds no memory to read its JSON is answered with `429` or `503`, not as a broken request (ADR-0910).
* Federation `/state` and `/event_auth` answer `502 M_TOO_LARGE` over 64 MiB of events, and `503` while there is no
  memory for them (ADR-0935).
* A client that reads a large answer slowly keeps only the body in memory, for 60 s and 1 s more for each 128 KiB, and
  a user has at most two large answers at a time, one of them over 64 MiB (ADR-0937).
* The to-device messages of a sync are part of the memory it asks for and are written one at a time. A full queue was
  built as a tree outside that budget (ADR-0936).
* The memory of a costly JSON body goes back to the system after the runtime lock is released, not under it (ADR-0944).
* An event for many remote servers is parsed once when it is queued, not once for each server (ADR-0945).
* A re-sent event that another server than its own delivers no longer makes the server read the room's whole state
  (ADR-0919).
* Sliding sync parses only the events it uses of the state of a room the user left, not the whole state.
* A list of room state from one server can no longer make this server reject another server's ban or power-level
  change for good. Some forged lists can still delay a ban (ADR-0917, ADR-0918).
* A ban or other event that this server first fetched because another event named it now takes effect when its own
  server delivers it. It was answered as handled and did nothing (ADR-0919).
* Thousands of invented server names can no longer stop outbound federation: places and turns are shared by registered
  domain, and servers that never answered or fail now hold at most half of the queue (ADR-0946).
* An invite that another server refuses no longer holds back messages, bans and receipts for that server. It is never
  sent after the event that withdraws it (ADR-0945).
* A server without a place in the outbound queue gets one from whoever holds the most. What was accepted for a server
  that answers is never removed for another, nor for invented names under its domain when it fails (ADR-0948).
* The outbound queue is bounded in bytes, about 128 MiB by default, refuses invalid server names and remembers at most
  16,384 idle servers (ADR-0947).
* A JSON document with more than 2^23 values is refused before memory is taken for it: a 64 MiB `send_join` answer of
  tiny values took 2.1 GB, and three joins killed a server with 4 GiB (ADR-0908).
* JSON documents that take much memory share 896 MiB for each process. A federation request that finds no room gets 503
  and can be sent again; ordinary requests never need the budget (ADR-0910).
* A federation request that this server cannot sign is no longer sent with an empty signature (ADR-0910).
* A ban is stored together with its effect. When the server stopped, or a write failed, between the two, the ban was
  undone for good; bans that an earlier version left so take effect at the next start (ADR-0952, ADR-0953).
* Such a ban takes effect at that start also in a room whose create event had lost its state row (ADR-0957).
* A received event is stored in one database commit, however many state keys it changes. One event could stall the
  server with a commit for each key (ADR-0952).
* An event that only this server cannot verify no longer keeps later events, such as a ban, from being accepted. The
  state another server lists for them adds to what is known here and does not replace it (ADR-0956).
* A start no longer takes time that grows with the square of the stored room state, which a remote user could make too
  long, and no longer restores state that the room has dropped (ADR-0957).
* A presence message from another server is one database commit instead of up to 200, and none when it repeats what is
  known; setting idle accounts unavailable is one commit as well (ADR-0958).
* A read-receipt message from another server costs as much as the receipts in it, no longer as much as all receipts
  that its users hold (ADR-0959).
* `/event_auth` for a rejected event is a 404, and its chains and those of `/state` hold state events only: a server got
  hidden messages by naming them in a rejected event's `auth_events` (ADR-0960).
* To-device deliveries are charged to their sender, a user or a whole server: past about 12,000 a minute the request or
  transaction gets 429 and can be repeated (ADR-0961).
* The typing, receipts, presence and device changes of a request take one place in the outbound queue for each server,
  and none when they change nothing (ADR-0962).
* Typing, receipts, presence and device lists leave a quarter of the outbound queue to events and to-device messages
  (ADR-0963).
* An invite that another server sends again is answered 200 and changes nothing, also after the user rejected it or it
  ended to make room; it got 500 on every try, so the sender kept repeating it (ADR-0964).
* When stored invites from other servers fill their total, the domain that holds the most makes room for one that holds
  less; an ended invite is in `rooms.leave` of `/sync` (ADR-0965).
* A user can always reject an invite from another server, also when that server is down or answers with errors
  (ADR-0965).
* Other servers can no longer invite a deactivated account, and its pending invites end with it (ADR-0965).
* A pending invite of which only the room's state is left is still shown with its room name, withheld when the user
  ignores the inviter, and rejected in the room itself (ADR-0965).
* A room key from another server that arrives while the main process is busy is no longer lost behind a 200: the sending
  server gets 503 and sends it again (ADR-0910).
* A key backup upload, `POST /keys/upload`, `/keys/claim`, a peer's `/user/keys/claim` and an EDU for a room's servers
  each make a fixed number of database commits; one request could stop the server for a minute (ADR-0921).
* One `PUT /room_keys/keys` or `PUT /room_keys/keys/{roomId}` holds at most 5,000 sessions, else `413 M_TOO_LARGE`
  with nothing stored (ADR-0921).
* The context walks of one `POST /search` share a budget of 40,000 rows and 4 MiB and judge each event once, and the
  scan for matches reads at most 16 MiB; the walks had no limit (ADR-0922).
* An event filter's `types` and `not_types` hold at most 16 patterns with a `*` before their last character, else
  `400 M_INVALID_PARAM`; a long pattern no longer takes long to match (ADR-0922).
* A page of `GET /notifications` ends at 2 MiB of event JSON and has a `next_token`: 1,000 events of 62 KB took more
  than 2 GiB of memory (ADR-0923).
* `PUT /sendToDevice` names at most 256 remote servers that share no room with the user, else `413 M_TOO_LARGE` with
  nothing queued; one request could fill the queue that all users share (ADR-0924).
* The push badges of one event or profile change parse at most 2 MiB of events between them, each event once for all
  recipients; large events and replies to them could hold the runtime lock for many seconds per message (ADR-0904).
* The unread counts of one `/sync`, sliding sync or `GET /notifications` request parse at most 512 KiB for a room and
  12 MiB for all, plus 4 KiB kept back for each room; past that, a count is a lower bound (ADR-0904).
* That bound includes thread parents, power levels and the user's own membership and history visibility events, and a
  sliding sync request counts a room once, not once for each list sorted by notification count (ADR-0904).
* Storing a state event finds the row it replaces through the state index, no longer by reading the state of every room,
  so a large `send_join` answer cannot hold the server for minutes (ADR-0344).
* An event is stored without the unverified signature entries and repeated references its rows cannot hold; one such
  entry used to refuse the event, or a whole join, on SQLite and PostgreSQL (ADR-0897).
* A device-list change reads and deletes its own row by the whole primary key, in one transaction with its stream
  position; each change used to read the whole table and every row of the observer (ADR-0898).
* A refused batch of receipts still records the sync positions it took. After a restart they were given out again, and a
  client whose token was past them could lose a later message (ADR-0901).
* The start deletes rows of earlier versions with an ID or type over 255 bytes or a type that is not UTF-8, and unused
  delivery records of servers that never answered, before it loads them; it logs how many (ADR-0899).
* A PostgreSQL database whose encoding is not UTF8 is refused at start; see the release notes (ADR-0900).
* The rows of one `PUT /sendToDevice` are one database transaction, not one for each device (ADR-0901).
* `POST /keys/device_signing/upload` from an OAuth session with a body that is no JSON object is `400 M_BAD_JSON` before
  the user's approval is taken; after an approval it was read as an object that was not there (ADR-0916).
* `POST /keys/query` answers each device once, however often the request repeats its ID, asks another server for it
  once, and no longer searches every device of the server for each one (ADR-0912).
* A path, or the query of a `/_matrix/` route, that does not decode to UTF-8 is `400 M_INVALID_PARAM` on every client,
  media and admin route: a to-device type of the byte 0xFF made every later sync of its recipient empty (ADR-0913).
* `GET /sync` leaves out a stored event it cannot serialise, logs how many and never what they hold, and never answers
  200 with an empty body; a room ID escaped twice in a path no longer names another room (ADR-0913).
* Room and session IDs of a key backup, user and key IDs of a signature upload and account data types are at most 255
  bytes (`400 M_INVALID_PARAM`): each stored row repeats them, and their length was not limited (ADR-0914).
* The event ID of `PUT /redact`, the room ID or alias of a join or knock, and the room ID, user ID or server name of an
  administrator's policy rule or review are at most 255 bytes as well (ADR-0914).
* `/upgrade` of a room whose ID holds a percent sign writes the tombstone and the power levels to that room, not to the
  one its decoded ID names (ADR-0913).
* A transaction ID that is not UTF-8, stored by an older version, no longer hides the sender's own event from `/sync` or
  makes `GET /rooms/{roomId}/event/{eventId}` a 500 (ADR-0913).
* With a federation worker, a federation path that does not decode to UTF-8 is `400 M_INVALID_PARAM` before it is
  forwarded (ADR-0913).
* `POST /join/{#alias}` reads at most 1 MiB of another server's answer, without the runtime lock, and keeps only the
  `join_max_candidates` first valid server names of it (ADR-0915).
* An answer to it whose room ID does not start with `!`, or is over 255 bytes, is malformed: 502 (ADR-0915).
* `GET /hierarchy`, `GET /room_summary` and the federation hierarchy answer parse at most 1 MiB of stored events for a
  request and keep only its text; 200 large links took 470 MiB, and a few requests ended the server (ADR-0902).
* A `/hierarchy` page ends when that budget is used up, or when it may ask other servers for no more rooms; its
  `next_batch` names a place in the space tree, so no page reads the ones before it again (ADR-0902).
* A restricted room in a space or a room summary is judged by the first 32 entries of its join rule, as a join is, and
  each named room is read once for a request; 20 rooms of 700 equal entries held the server for 38 s (ADR-0902).
* A federation hierarchy answer lists a space's links smallest first within the budget, and does not call a child it
  left out inaccessible (ADR-0902).
* Administrator authority needs a TOTP step-up of the session, at `POST /_merovingian/admin/mfa`, for 15 minutes;
  secrets are enrolled offline with `--enrol-admin-totp` and sealed under the master key (CASA 3.3.1, ADR-0887).
* The operator routes are served only on a new loopback or private admin listener, `listeners.admin.bind` (default
  `127.0.0.1:8010`); a scrape token (`listeners.admin.metrics_token_file`) reads only health and metrics (ADR-0887).
* The administrator TOTP uses HMAC-SHA512, and the enrolment URI says `algorithm=SHA512`; the authenticator app
  must support SHA-512 (ADR-0890).
* Locking or suspending an administrator ends that account's TOTP step-ups, so lifting the lock within 15 minutes
  needs a fresh code (ADR-0887).
* The otpauth URI, a new registration token's random bytes and a token the store refuses are wiped with
  `core::secure_zero`, and the URI is built in one buffer. The copies sent to the administrator are not wiped.
* The federation worker's Landlock check also guards `listeners.admin.tls_private_key_file` and
  `listeners.admin.metrics_token_file`, and the sealed TOTP secret is bound to its SQL insert as a sensitive value.
* The store refuses a registration token row whose expiry is more than 48 hours after its creation, at a mint and
  when the row is read back from the database (CASA 1.1.2).
* `federation.worker.apply_hardening=false` is logged at CRITICAL on every start, by the main process and the worker.
  CASA gap G9 closes as owner-agreed exception E3, and 6.2.1 becomes Exception (ADR-0894).
* No answer of the admin listener carries a CORS header, for any origin: with `server.cors.allowed_origins` at its `*`
  default, a web page could read every answer of `127.0.0.1:8010`, the 500s included (ADR-0887).
* A locked or suspended administrator holds no authority during a step-up; a secret is stored only once its URI is
  written, and deactivation deletes it in the same transaction; listener binds are compared as addresses (ADR-0887).
* Registration tokens expire (CASA 1.1.2, gap G1): an administrator mints each one for 24 hours by default and
  48 hours at most; the database keeps only a keyed hash, and a use is counted before the account exists (ADR-0886).
* The packages no longer write a registration token that never expires; `security.registration.token_file` is
  ignored, its file never read, and logged at CRITICAL on every start (ADR-0886, ADR-0891).
* A registration token revoked or expired during the password hash creates no account: it is judged again just before
  the account commits; a stored hash is `registration-token-digest:v1:` and exactly 64 hex digits (ADR-0886).
* LiveKit tokens are HS256, signed only by typed functions that cannot grant room creation, administration or hidden
  participants; the API secret is read per token and never logged (ADR-0828).
* LiveKit's webhook is believed only when signed with the API secret for its exact body and recent, and even then only
  brings a check forward: it never sends or restarts an event (ADR-0833).
* The federation worker refuses to start if a Landlock rule would let it read the LiveKit API secret file (ADR-0062).
* The packaged LiveKit SFU never runs as `merovingian`, has no capabilities, and gets the API secret in a file of its
  own; the setup helper never prints the secret, passes it in argv or replaces a file (ADR-0860).
* A LiveKit call's host lookup counts against the call's deadline: the exchange gets only the time the lookup left,
  and none starts once the deadline has passed (ADR-0830).
* A sticky event's hour starts when this server first saw it, or earlier if its timestamp says so: neither a remote
  server nor an application service's `?ts=` can extend it (ADR-0854).
* A sender, local or remote, keeps at most `max_per_sender` unexpired sticky events; one more expires their oldest, so
  one user cannot grow the table or every room's sync without bound (ADR-0854).
* A room keeps at most `max_per_room` unexpired sticky events; one more expires the oldest of the server holding the
  most, so a server flooding a room displaces only its own, never another server's call memberships (ADR-0857).
* A client's sticky duration above 2^53-1 is refused, so a composed event stays canonical JSON (ADR-0853).
* A joining server that the federation policy or the room's ACL denies is sent no sticky events, and only events this
  server sent and still holds in that room are ever pushed (ADR-0856).
* A redaction whose target has not been received is never sent as a sticky event: the sticky exemption skips history
  visibility only (ADR-0862).
* A sticky event that expires a sender's row in another room refreshes the federation worker's snapshot of that room,
  so the worker stops serving the removed event (ADR-0862).
* `server.turn.ttl_seconds` above 86400 is refused: a shared-secret TURN credential cannot be revoked, so it now
  expires within 24 hours as CASA 2.2.3 requires (closes CASA gap G2).
* A sliding sync `pos` is bound to the user and device it was issued to; any other is `M_UNKNOWN_POS`, so one user can
  no longer continue another's connection (ADR-0866).
* An account's presence changes at most once every 5 s (a later sync's change is dropped, `PUT /presence` is 429), so a
  flip loop no longer fills the federation queue; a prune visits only expired accounts (ADR-0875, ADR-0876).
* A full presence tracker's refused changes and evicted accounts are logged at warning level as
  `presence.tracker.full`, at most once a minute with how many of each, so an operator sees it saturate (ADR-0876).
* The shipped wraps (curl, SQLite, yyjson) and the static tarball's Alpine libraries are checked against OSV and fail at
  CVSS 7.0, unscored advisories included, unless a dated exception covers them (CASA 6.1.1, ADR-0883).
* The weekly dependency scan now fails: Grype fails on a fixed high advisory, and a failed scheduled run opens an issue
  (ADR-0883).
* An advisory exception past its review date fails the check even when its advisory is gone, never excepts a finding,
  and a recorded date after the day of the run is refused (ADR-0883).
* A failed scheduled scan reads every page of open issues before it opens one, and the advisory check's message names
  the fix for each kind of failure: a fixed release, an exception for an unfixed wrap, or a review (ADR-0883).
* The advisory check refuses a malformed OSV answer or record, and an Alpine record with no range for the queried
  package, rather than skipping it, reading it as unfixed or crashing (ADR-0883).
* An Alpine advisory bounded only by `last_affected` or a finite `limit` fails closed as one with no known fix, not
  as a fixed one, and its message names no release to move to (ADR-0883).
* `merovingian-server` ignores `MEROVINGIAN_TEST_DISABLE_HARDENING` and always applies its runtime hardening; only a
  test executable can leave its own process unhardened (CASA 6.2.1, gap G6, ADR-0884).
* Every TLS connection requires TLS 1.3: the listeners, outbound requests and SMTP pin it in code and fail closed,
  and PostgreSQL connections carry `ssl_min_protocol_version=TLSv1.3` (CASA G4 closed, ADR-0880, ADR-0882).
* A PostgreSQL connection string that sets `ssl_min_protocol_version` or `ssl_max_protocol_version` to anything but
  `TLSv1.3`, empty included, is refused, and `PGSSLMINPROTOCOLVERSION` no longer applies (ADR-0882).
* Each host in `appservice.allow_cleartext_hosts` is logged at CRITICAL on every start; the list is for local
  backends only (CASA 4.1.1 and 7.1.1, ADR-0881).
* Pushers may name only gateway hosts on `server.push.allowed_gateway_hosts` (default `matrix.org`): others are refused
  with `400 M_INVALID_PARAM` and never sent to, closing CASA gap G8 (7.1.2, ADR-0889).
* Application-service registration files (`as_token`, `hs_token`) are read as secret files: owner-only mode `0400`, no
  symlink, locked memory. An insecure, empty or oversized one fails `--check-config` and start (CASA G7, ADR-0888).
* Every secret-file load is logged as `secret_file.loaded` under `secret_files`, by key and path, never content: info
  when new or changed for that key, debug when unchanged; a load it cannot log is refused (CASA 6.7.1, ADR-0888).
* The operator review route refuses a room ID or server name over 255 bytes, as the client route does (ADR-0914).
* A media ID is at most 255 bytes, checked before another server is asked; an administrator can still act on any
  stored item (ADR-0940).
* A federated to-device message type or sender, or a receipt `thread_id`, that is not well formed is dropped alone.
* Both internal request dispatchers refuse a path that does not decode to UTF-8 with `400 M_INVALID_PARAM`.
* The `get_missing_events` request percent-encodes the room ID.
* A federated join is refused with `502` while the room's encryption, server ACL or history visibility cannot be
  verified; before, the room was joined without the setting and apps sent plain text (ADR-0942).
* The static Linux build's vendored curl moves to 8.24.0, which fixes CVE-2026-124332, -124334, -124335, -125700
  and -125701, each scored 7.5; the OS packages use the system libcurl (CASA 6.1.1, ADR-0883).
* One server can no longer use up the signing-key lookups that the events of all other servers need: each registered
  domain has a share, and a key refused to a known server is looked up later, in turns (ADR-0966).
* The main process does nothing for an event a federation worker relays unless it is serving a request it verified for
  the server the event is said to come from; the sender is told to try again (ADR-0991).
* On SQLite, a small event into a very large room no longer stops everyone's requests while the room is read again for
  the federation worker: no read holds the database for longer than a few hundred rows take (ADR-0967).
* On SQLite with a slow disk, constant writes no longer keep a federation worker's room reads from starting (ADR-0967).
* Anonymous requests can no longer fill the pool of password-reset sessions: resets have their own pool, and a full one
  drops a session that its `sid` brings back (ADR-0973).
* A password-reset code belongs to the address: a stranger's wrong codes no longer void it. The day's ten mails are
  paced, and one client causes at most three (ADR-0973).
* A locked account is sent no reset mail and gets no new password by email. A reset mail known never to have left the
  server no longer counts towards the day's ten (ADR-0973, ADR-0996).
* A password-reset code is refused once its 15 minutes are over; before, it was still good at that very moment.
* A locked user is refused by the join itself too, as a suspended one is.
* An administrator's quarantine or removal of a remote file lasts until an administrator ends it, whatever becomes of
  the cached copy and however the server name is written (ADR-0974).
* That covers a server name with a dot at the end, a port with leading zeros and each form of an IP address too, and
  rules stored under such a name are renamed at the start (ADR-0982).
* Sliding sync state is counted whole and limited to 128 MiB for each user and 1 GiB in total: the longest unused
  connections make room. It ends with the device, and a subscription must name a room ID (ADR-0975).
* A page of the public room list is made from at most 4 MiB of state events, for clients and for federation: before, a
  request without an account parsed 500 KB for each padded room (ADR-0976).
* A repeated request for the public room list parses nothing: what was read of a room is kept until its state changes.
  The JSON values parsed are limited too, an answer is at most 1 MiB, and an address may send 120 a minute (ADR-0981).
* A page of `/messages` or `/initialSync`, and each side of `/context`, parses at most 2 MiB of events, and a sync at
  most 512 KiB for each timeline; before, large events made one request hold up all others for seconds (ADR-0977).
* A push notification that finds its gateway busy waits instead of being lost, and the senders take turns: before, one
  user's messages to a large room made others lose most of their notifications (ADR-0978).
* `/relations` and `/threads` find a page in an index and end it after 2 MiB of events, with a `next_batch`. With the
  checks of what the user may see, that takes 6 MiB and 4 MiB at most, besides bundled aggregations (ADR-0990).
* A pusher holds at most 4 KiB of `data` beside `url` and `format`, and 2 KiB in each other text; more is refused with
  400. One stored with more still gets its notifications, without that data (ADR-0978).
* Room summaries and space hierarchies use what the server already read of a room, and the values that such a request
  may parse are limited, not only the bytes (ADR-0981).
* The answer of another server about a space is not used when it holds more than 262,144 JSON values.
* A message no longer parses again the push rules and ignore list of every member of the room, and members who stored
  much share a fixed cost for each message, so they cannot make every request wait (ADR-0979).
* A user who keeps changing their display name or avatar no longer slows every request: a change is sent to 4 rooms at
  once instead of 16, a third change within 5 s waits, and the job that sends the rest pauses for longer (ADR-0980).

## Bug fixes

* A stored event that cannot be read is left out of `GET /state`, which answered `{}` in its place, or 500 for the whole
  room (ADR-0936).
* Creating a direct chat no longer replaces the user's list of direct chats when the server has no memory to read it.
* The list of threads leaves out a root event of an ignored user that cannot be redacted. It was sent as it was.
* Over TLS an answer of more than 1.9 MB is no longer cut off on a link of 1 Mbit/s (ADR-0937).
* A stored row of account data or key backup that is not valid JSON no longer spoils the whole answer (ADR-0932).
* A gap of 20 or more missed events can be closed again when the other server's list of state names an event that this
  server had rejected only for the state before it (ADR-0918).
* No list of state from another server is used when the state can be computed from stored events (ADR-0917).
* `GET /notifications` no longer says `read: false` of a threaded event the user has read because the events before it
  on the page had used up the budget, and `limit=0` returns one notification, not an empty page (ADR-0923).
* An event whose thread is not known because a read budget ended is no longer counted in the main timeline; the count
  stops there and stays a lower bound (ADR-0904).
* An unread-notification email is no longer dropped when the count stopped early at 0; a lower bound is given as
  "At least N unread notifications", or without a number (ADR-0904).
* That email is not sent when nothing since its first notification is unread, and rooms read with receipts for the
  thread `main` no longer use up the bytes that the unread counts of other rooms may read (ADR-0943).
* A key claim that cannot be stored is an error. It was answered with the fallback key, as if no one-time key were left.
* A space hierarchy or room summary answers `429` when there is no memory to parse the answer of another server. It took
  the room for one that does not exist.
* The openSUSE package now runs `%systemd_pre`, so the host's systemd preset policy applies to `merovingian.service` on
  install as it does on Fedora and RHEL; without it openSUSE never applied the policy.
* `use_state_after`: a room forked at `since` now gets exactly what changed since what the client was told, read from an
  in-memory log of state changes, and so does a left room (ADR-0827).
* SQLite writes share one connection, whatever `database.pool_size` says: a second write connection waited for the
  first's lock by polling, lost to its back-to-back commits and was refused after 5 s, failing the write (ADR-0834).
* ccache now caches compiles in CI: the jobs restored a cache but compiled without it, so it stayed empty; only `main`
  writes the cache (ADR-0843).
* `claude/**` and `codex/**` pushes no longer run every workflow a second time beside their pull request (ADR-0841).
* The NetBSD jobs fetch and verify their packages on the CI host and cache them, instead of paying a three-minute
  mirror stall per package inside the VM (ADR-0844).
* Coverage and the SonarQube Cloud scan share one instrumented build; Codecov uploads from a job of its own, away from
  the Sonar token (ADR-0846).
* The ThreadSanitizer job fails when its build or tests fail: the step piped into `tee` without `pipefail`, so it
  reported `tee`'s success.
* clang-tidy runs on pull requests: a failed diff on the shallow checkout read as no changed files. It now checks the
  lines a change adds or edits, and a push to main checks the commits it added (ADR-0847).
* clang-tidy gets 15 minutes per file and 90 for the job: the largest test files outran the first limit of two
  minutes on a busy runner, and a file the timeout killed failed the check with no finding (ADR-0847).
* The NetBSD package fetcher matches NetBSD's version order, uses only a summary holding every required package and
  moves to the next mirror on a bad file; the guest tries the cached packages alone before any mirror (ADR-0844).
* A failed Codecov upload fails the `codecov` job instead of the required `coverage` check; its report is kept 30 days
  so the job can be re-run alone (ADR-0846). `coverage.yml` grants its permissions per job, none to the workflow.
* Every action the `codecov` job runs is pinned to a commit, since the job holds `CODECOV_TOKEN`; its artifact
  download was a tag.
* PDU ingestion refuses a caller that holds the runtime lock: it would take the room's lock in the reverse order and
  could deadlock against an ingest of the same room (ADR-0848).
* SRV lookups on glibc each own their resolver state, set up and torn down under a lock that ThreadSanitizer can see;
  the query itself stays unlocked (ADR-0849).
* Tests no longer read what a mock server's thread recorded before joining it, count concurrent discovery calls
  atomically, and keep Catch2 assertions off mock threads, so the `tsan` job reports no races.
* The mlock and forked-task-count scenarios skip under ThreadSanitizer, as the mlock ones already did under ASan:
  TSan's own interceptor and background thread make what they check unobservable.
* The decoder seccomp filter's forked children skip under TSan, whose background thread the filter kills for sleeping,
  so a child that made only allowed calls no longer fails the `tsan` job at random (ADR-0852).
* A sliding sync long poll is no longer answered with nothing by a typing or receipt change outside the extension's
  scope (ADR-0861).
* A sliding sync long poll now wakes when the user's own receipt reorders a list sorted by notification count
  (ADR-0861).
* A sliding sync long poll now wakes when the user's own tag or `m.direct` moves a room into a filtered list
  (ADR-0861).
* A room entering the sliding sync typing scope now gets who is typing there, and a room back in the receipts scope
  the receipts that changed while it was out (ADR-0863).
* A slower package run of an older `main` commit no longer replaces a newer `latest`, nor does a run `main` dropped:
  publishes run one at a time, and each must be on `main` and equal or descend from the `latest` tag (ADR-0850).
* Publishing `latest` moves its tag instead of deleting it, so a failed publish can no longer let an older queued build
  replace a newer one (ADR-0850).
* The scenarios that race a request against a password hash pause the hash until the other request is made, so a slow
  runner can no longer make them fail, or pass without testing the race (ADR-0851).
* The scenario of a live federation worker whose channel fails answers the worker's room list request, so a slow runner
  can no longer end the worker before the test has read its process ID.
* The test-only local router runs inbound federation without `runtime.mutex`, as the server does, so its PDU sink no
  longer refuses every transaction's PDUs for a held lock (ADR-0848).
* The directory, profile, device keys, user devices and one-time-key claim federation providers take `runtime.mutex`
  themselves, as the other store readers do, so main never reads its store unlocked through them (ADR-0711).
* A sliding sync sticky backlog larger than `limit` is delivered over several responses when no stream advances: such
  a response's `pos` carries a page, so the next request acknowledges it rather than reading as a retry (ADR-0862).
* A lazy-loading `/sync` sends a sticky-only sender's member as of the timeline's start, or as of the response when that
  state has none, rather than at the oldest sticky event (ADR-0862).
* A rejected or withdrawn invite wakes the invitee's sliding sync long poll and stays in the list as `leave`, as MSC4186
  says; an accepted one is sent as a new joined room (ADR-0864, ADR-0867).
* Any other change of a user's own membership answers their sliding sync long poll, so an invite withdrawn outside
  every window updates the list; a new invite does only if a subscription or a list's filters hold it.
* A sliding sync response reporting an invite, knock or departure at an unchanged position carries a new page, and an
  invite is recorded at its own position, so the next request does not receive the room again (ADR-0864, ADR-0867).
* A parked sliding sync long poll judges a new invite against its lists' filters from the user's own membership rows,
  never a pass over every room the server holds (ADR-0665).
* Sliding sync's e2ee extension sends no `device_lists` without a `pos`, and `timeout` without a `pos` is ignored
  (MSC4543, MSC4186, ADR-0865).
* Turning on sliding sync's `account_data`, or a room entering its or the receipts scope, answers a long poll with what
  predates `pos`, under a new page, and is not sent again (MSC4548, MSC4551, ADR-0869).
* A sliding sync room whose name or avatar changed or was removed is sent again, `null` once removed, even with no
  timeline or `required_state` to carry it (MSC4186, ADR-0869).
* A sliding sync long poll wakes for a tag that moves a room into a list filtered on `tags` or `not_tags`, and for an
  `m.direct` change of a sent room's `is_dm` (ADR-0869).
* A knock on a room this server holds is filtered on its encryption, type and name, which read empty before.
* A departed room's sliding sync timeline holds at most `timeline_limit` events, its `prev_batch` from the oldest kept.
* An invite into a sliding sync list filtered on `spaces` answers a long poll; the space read as not joined before.
* A sliding sync knock or departure stored while an earlier commit was in flight is sent once; every later poll
  sent the room again, and woke for it, until that commit ended (ADR-0867).
* A sliding sync `required_state` object reads `"*"` as a literal type or state key, as MSC4186 says; it matched
  every value, so `exclude: [{"state_key": "*"}]` withheld every state event (ADR-0865).
* A room a sliding sync connection held in its receipts scope before is not sent its initial receipts again when it
  comes back with a floor equal to `since`; only a room never held there is (ADR-0869).
* A departed room is filtered by `is_encrypted` as it was when the stay ended; an encryption event sent after the
  user left counted, so a later ban moved the room into the encrypted list (ADR-0867).
* A kicked or banned room built with lazy members holds the kicker's member event, and one sent with
  `timeline_limit` 0 carries a `prev_batch` with its `limited` (ADR-0867).
* Deciding a departed room's place in a sliding sync list reads the user's own membership row, not every row of the
  room, and its `by_recency` key parses at most 128 KiB of event JSON per room (ADR-0867, ADR-0655).
* A list the previous sliding sync request had and this one dropped no longer puts its window in an extension's
  scope or its long-poll check, so typing or receipts there no longer answer the poll with nothing (ADR-0861).
* A sliding sync room whose name or avatar state resolution removed is sent `null` for it; it was left out, so the
  client kept the old one (ADR-0869).
* An invite rejected or withdrawn while a sliding sync request asked for no lists is listed as `leave` when the lists
  come back; the room was dropped as never sent (ADR-0867).
* The Fedora 44 and 45 RPMs build again: GCC 16 refused `std::ranges::find` with a bare string literal under C++26,
  and `reject-unsafe.sh` now rejects that form in code and tests (ADR-0870).
* The server compiles with the Fedora RPM's flags again: GCC 16 refused lookups used without a check in the outbound
  queue, the memory estimate for a state read and the count of a user's large answers.
* The AlmaLinux and openSUSE CI suites install diffutils, which the integration shard check needs for `cmp` and `diff`.
* Two clients of one account, one syncing online and one `unavailable`, no longer flip its presence on every sync: an
  online device holds the account online for 5 minutes (ADR-0875).
* A classic `/sync` whose only news is the caller's own presence keeps waiting instead of answering nothing (ADR-0873).
* A classic `/sync` with `full_state=true` is answered at once, whatever its `timeout`, as the spec says; it waited
  like any other long poll (ADR-0873).
* A sliding sync refused with `M_UNKNOWN_POS` no longer changes the caller's presence: `set_presence` is applied
  only once the `pos` is accepted (ADR-0876).
* `docs/observability-audit.md` named the wrong logger for `presence.sync.set`; it is `client_server`.
* The example configurations list every module a structured logger call names (twelve were missing, `token` is
  gone), and a tooling test fails when that list and the modules the sources name differ (ADR-0872).
* The TURN log calls mark GCC's cleanup of their braced field lists excluded from coverage, a compiler path no test
  can reach; the testing standards say when such a marker is allowed (ADR-0874).
* A CI failure report shows each failed test's Catch2 output, however early it ran, within a 4000-line cap that it
  reports; a tail of the log lost it behind later tests. The `tsan` job gets a report too (ADR-0877).
* Links in the docs the static tarball and CI artifacts ship now resolve: a shipped target stays relative, any other
  opens on GitHub at the build commit; a link to nothing, or out of the tree, fails the build (ADR-0885).
* Every archive ships its docs from one list in `stage_release_docs.py`; the CI artifacts gain `LICENSE` and
  `release-process.md` and put `README.md` at their root, as the tarballs do (ADR-0885).
* Sliding sync reads only the device's own one-time and fallback keys on each request, not every user's.
* The device lists sent to a joiner's server are queued in commits of up to 512, not one for each device.
* A room directory query over federation costs less for a room with members of many servers.
* A room of a space whose only server is slow to answer is asked for again on the next page of the space listing. It was
  left out, and so was the rest of a space on that server (ADR-0902).
* A server named by an IPv4 address that has answered counts as known when places for retained events are shared out
  (ADR-0896).
* A join gives its share of the parse memory back before it applies the events that arrived meanwhile, so other large
  joins are not refused for up to 45 seconds more (ADR-0910).
* An event that arrives during a join is retained when this server has no room to take it in. It was lost (ADR-0929).
* The limits on key backups, key signatures and key requests hold also while memory for JSON is short. A check that
  could not read the body counted it as within its limit (ADR-0910).
* A to-device message that there is no memory to read is no longer sent as `{}` and then deleted: `/sync` answers `429`,
  and the message stays queued (ADR-0910).
* A sync filter, a key backup's `auth_data` or a pusher's extra `data` that there is no memory to read is answered with
  `429`. It was taken for absent (ADR-0910).
* A `PUT` of key backup sessions with a body of the wrong form is answered with 400 `M_BAD_JSON`, not 500.
* A search with context holds one event's parsed form at a time, not those of every context event (ADR-0936).
* A federation request whose frame the worker or the main process can no longer read for want of memory is answered with
  a failure at once. The other side waited for its whole timeout (ADR-0910).
* A mint deletes only expired registration tokens, so a registration holding a token's last use during its password
  hash is no longer refused when another token is minted; the cap of 1024 counts unexpired tokens (ADR-0893).
* `scripts/check_dependency_advisories.py` exits 2 with a reason, not a traceback, when OSV's answer is cut short,
  has a bad status line or is not UTF-8; a test drives each transport failure through the real `osv_post`.
* The workflow test reads the advisory step as a step, so a chained `|| true`, a step-level `if:` or
  `continue-on-error` fails it, and the start-up hardening test binds the admin listener on a free port.
* TOTP tests check a code with a leading zero and that the step after the last one used is accepted, and new tests
  show a minted registration token is stored only as its keyed hash.
* The database docs give the schema as seven steps at version 7, and the capability tracker lists the CASA security
  minimum as `production-gated`: every CI run and release checks its document (ADR-0879).
* The CASA document lists a weakness: the in-process capability drop ignores each capability it cannot drop, and only
  the main process refuses to start on the read-back. The packaged systemd unit empties the bounding set itself.
* The CASA document records `http` URL previews as owner-agreed exception E4 under 4.1.1: with previews on, an
  `http` page or image is fetched in cleartext, as before, and the switch table lists the setting (ADR-0895).
* The six local string-wipe helpers are now one `core::secure_zero(std::string&)` overload, with its own test, and
  a new test checks that a worker started with its hardening off logs that at CRITICAL itself (ADR-0894).
* The CASA shape check now refuses an exception whose owner's-agreement cell names no ADR file in `docs/adr/`, so a
  green check means each owner agreement is on file. The worker-log test now fails if the worker hangs.
* The federation worker tests now check that each config file write succeeded, and the worker-log test removes its
  scratch directory.
* The CASA shape check now accepts an exception's ADR link only as `[ADR-NNNN](adr/NNNN-name.md)` for that ADR's own
  file, and refuses any other link form, so an entry cannot name one decision and link to another.
* The CASA shape check now refuses an ADR file that is a symlink, and a gap or exception row without its leading
  pipe, which it used to skip as prose.
* The CASA shape check now refuses a table row with an escaped pipe (`\|`), which it used to split as a cell boundary,
  so a row with an empty cell could pass.
* The docs and comments on `http` URL previews now say the server adds no credential but the URL may carry one (E4),
  and ADR-0892 and the capability tracker record previews as decided by ADR-0895.
* A test of the push delivery line no longer changes the pushers without the runtime lock, a data race that
  ThreadSanitizer reported.

* The binary start-up hardening scenario fails unless the server logs its hardening plan as applied in full, and
  skips, as a recorded skip, only when a refusal names controls the runner may lack (CASA 6.2.1, ADR-0951).
* `integration-tests-serial` passes `--allow-running-no-tests`, so its one scenario's recorded skip does not fail
  the suite: Catch2 exits 4 when every test it selects skips (ADR-0951).
* The admin second-factor enrolment test opens the stored secret and proves it holds the secret in no encoding and
  that another master key cannot open it; its scrape-token and SQLite files are removed after each scenario.
* The admin TOTP secret and registration-token restart scenarios also run on PostgreSQL, so a non-empty
  `admin_totp_secrets` and `registration_tokens` table is read back by the PostgreSQL store.
* Conformance tests prove that an administrator who has not stepped up gets no override for directory visibility,
  room aliases or redaction (CASA 3.3.1, ADR-0887).
* `check_dependency_advisories.py` refuses a wrap whose version and source name different releases, so it never
  queries OSV for a release the wrap does not build (CASA 6.1.1).
* The test master key files are removed when the test process that wrote them exits; every run left one or more
  0400 key files in the temporary directory.
* The file a test writes a database URI or its generated master key to is created with mode 0600 before its
  contents, so no other user can read the password or the key before the mode becomes 0400.
* Project headers are included in quotes everywhere, and a test now runs `rewrite_merovingian_includes.py --check`
  over `include/`, `src/` and `tests/`; four files used angle brackets, one above its SPDX header.
* The locked-memory cache test runs as root too, and the worker socket-family test proves the filter admits IPv6 on
  a host without it; the IPv6 outbound test skips, as a recorded skip, only when the host has no IPv6 loopback.
* The cached signing-secret box key test runs as root too, where it used to pass without running, and its name now
  says what it proves: the server refuses a master key file whose mode is not 0400, even to root (ADR-0546).
* The test that every CI artifact stages its docs with the one stager reads the job's steps and settings, so a
  disabled step, a stager chained to `|| true`, or a job that sets `defaults` or `continue-on-error` fails it.
* The workflow tests refuse YAML their reader does not know instead of passing over it, and the CodeQL test fails
  when the SARIF filter can be skipped, or can fail, before the upload.
* The test of the library advisory check refuses a key it does not list on the workflow, the job or the check's step,
  and a step whose whole command is not the check (CASA 6.1.1, ADR-0883).
* The rule for when the binary start-up hardening scenario may skip is accepted, with its text unchanged (ADR-0951).
* The code builds on NetBSD again: `std::ranges::contains` and `std::views::zip`, which GCC 12's library lacks, are
  gone, and `reject-unsafe.sh` refuses such features on every pull request (ADR-0992).
* Two tests no longer depend on what NetBSD lacks: one filled a socket with `MSG_DONTWAIT`, which NetBSD ignores on
  `send()`, so it never ended, and one read file modes with `find -printf`.
* The Fedora and AlmaLinux packages build again: GCC took maps that are never empty for ones that can be, where room is
  made for a waiting response and for a push retry.
* The static Linux tarball links again, and only the pinned curl: PostgreSQL 19's libpq asked for Alpine's own
  `libcurl.a` as well, which the OSV check does not cover (CASA 6.1.1, ADR-0883).
* A password-reset mail whose send throws is now logged as `password_reset.mail_failed` when the line can be written. It
  still counts towards the address's mails, as the relay may have taken it (ADR-0996).
* The connection parker test builds on OpenBSD, and the test of server domains takes OpenBSD's reading of `1.2.3.0x`
  as an address.
* The dependency advisory test copies only the wrap files, not the unpacked sources beside them, which took longer
  than its time limit on OpenBSD.
* The test that calls to many servers leave no descriptors open no longer depends on how fast each server closes, which
  made it fail on OpenBSD: its servers now close only after the call has returned.
* The index of safety reports keeps its order in a `std::list`, so the client-server runtime and its start result can
  be moved without a possible exception, and the build checks it (ADR-0519).
* Two email scenarios that need an SMTP session are on the list of expected skips for RHEL's libcurl, and one of them
  now skips there instead of failing (ADR-0546).
* The 80 live PostgreSQL scenarios record a skip when there is no database, where they counted as passed, and the
  `coverage` and `postgres-integration` jobs fail on such a skip, so a lost database is seen (ADR-0995).
* Moving the homeserver runtime allocates nothing, so memory exhaustion there cannot end the process; the move also
  keeps the seen LiveKit webhook IDs and the push, email and media queues it used to replace (ADR-0994).
* Two tests that failed on a busy machine, as on OpenBSD in CI, no longer depend on its speed: what a withdrawal from
  the outbound queue costs, and whose retained events are retried first (ADR-0997).

## Release notes

Version 1.1.3 is in progress: a LiveKit token service built into the server for MatrixRTC calls, with delegated leaves,
an exact `state_after` on `/sync`, and sticky events (MSC4354) for Element Call. It adds migrations 004
(`livekit_delegations`) and 005 (`sticky_events`). After a restart, the first `state_after` sync of each room with news
carries its whole state once. A SQLite server no longer refuses writes under sustained write load, and
`database.pool_size` now applies to PostgreSQL only. Sliding sync follows MSC4186: every `pos` issued before the
upgrade is refused once (`M_UNKNOWN_POS`, clients start a new connection), and kicked, banned and left rooms now appear
in lists with their `membership`. CI now runs a core gate on a pull request and the full matrix in the merge queue:
turn the merge queue on in the "Protect main" ruleset, or pull requests merge after the core gate alone. A
configuration with `server.turn.ttl_seconds` above 86400 (24 hours) is now refused at start-up, with or without a TURN
server: set it to 86400 or less before upgrading. The server now ignores `MEROVINGIAN_TEST_DISABLE_HARDENING`, and a
test binary run by hand no longer needs it. Every TLS connection now needs TLS 1.3: federation peers, push gateways,
identity servers, application services, SMTP relays and PostgreSQL servers that offer only TLS 1.2 can no longer be
reached, so check each before upgrading (`docs/user-manual.md`). Push gateways other than `matrix.org` must now be
listed in `server.push.allowed_gateway_hosts`, or their pushers are refused and not sent to. Administrators must act
before upgrading: the operator routes move from `:8008` to the admin listener (`127.0.0.1:8010`), every administrator
needs a TOTP secret enrolled with `--enrol-admin-totp` (server stopped, master key set), and Prometheus needs a scrape
token; migration 006 is added (see the user manual, "Admin API"). Application-service registration files must now be
owned by the service user with mode `0400` (`chown merovingian` and `chmod 0400` each file): a group- or
world-readable, writable or symlinked one, an empty one or one over 256 KiB stops `--check-config` and start with exit
79. Registration tokens now expire and are minted by an administrator on the admin listener (migration 007,
`registration_tokens`): remove `security.registration.token_file` and delete the old token file, which is no longer
read; until then the server logs `registration.token_file_ignored` at CRITICAL on every start (ADR-0891). At most 1024
unexpired registration tokens exist at once, used-up ones included: past that, a mint gets `409` until one expires or
an administrator revokes one (ADR-0893). A server with `federation.worker.apply_hardening=false` now logs it at
CRITICAL on every start (ADR-0894). The server no longer starts on a PostgreSQL database whose encoding is not UTF8:
check yours with `SHOW server_encoding` before the update, and move the data first if it is anything else (user manual,
"PostgreSQL database encoding"). The first start deletes stored rows of earlier versions that can stop the server or a
user's sync, so make a backup of the database before the update; on SQLite, stop every other program that uses the
database first (user manual, "Rows the first start deletes"). A sync or search filter with more than 16 patterns that
hold a `*` before their last character is no longer accepted, a stored one included: the client gets `400
M_INVALID_PARAM` and must upload a new filter. `security.federation.outbound_queue_capacity` now counts places of 32
KiB instead of transactions: a transaction with a larger body takes several places, so a server that raised or lowered
the default of 4096 should check its value. A user who already stores more account data (8 MiB) or key backups (256
MiB) than the new limits keeps it all and is refused only growth: raise
`server.client_api.max_key_backup_bytes_per_user` before the update if a user has a backup of more than about 297,000
sessions. Large answers can now get `429` with a time to wait while others fill the memory set aside for them; on a
host with 4 GiB of memory, set `federation.worker.shards=1`. A `/sync` or room state request that needs too much memory
meanwhile gets `429` with `Retry-After`. Sliding sync `required_state` no longer carries `membership`, `prev_content`
or `transaction_id` in `unsigned`. A ban or other event that an earlier version rejected wrongly is repaired when
another server lists it again. Media stored under an ID longer than 255 bytes can no longer be downloaded; an
administrator can still quarantine or remove it. A room of another server can no longer be joined while a server needed
to verify its encryption, server ACL or history visibility cannot be reached (user manual, "A join refused because a
setting cannot be verified"); if a room joined before the update should be encrypted and does not show it, all your
users must leave it before one joins again.

# Version 1.1.2

## Features

* Delayed events (MSC4140): schedule, restart, cancel, send and look up one, on the v1.20 paths, the
  `org.matrix.msc4140` paths and `?org.matrix.msc4140.delay=` on `/send` and `/state` (ADR-0823).
* `/versions` and `/capabilities` advertise delayed events (`org.matrix.msc4140`, `m.delayed_events`)
  (ADR-0823).
* A due delayed event is sent by the server as its user through the ordinary send path: authorised when sent,
  never early, kept across a restart (ADR-0825).
* Migration 003 adds the `delayed_events` table; finalised events are kept per user up to a bound and 7 days
  (ADR-0824).
* `server.delayed_events.enabled`, `max_delay_ms`, `max_scheduled_per_user` and `max_finalised_per_user`, with
  built-in per-user rate limits (ADR-0826).

## Security Fixes

* None.

## Bug fixes

* None.

## Release notes

Delayed events for MatrixRTC, on top of 1.1.1. 1.1.2 migrates the database: on first start it applies migration 003,
which adds one empty table and changes no existing one. A 1.1.1 or older server refuses the migrated database, so
back it up before upgrading if you may need to go back. The feature is on by default; setting
`server.delayed_events.enabled = false` and restarting stops new scheduling, while events already scheduled are still
sent and can still be managed. Operators running Element Call keep `max_delay_ms` at 3600000 or more.

# Version 1.1.1

## Features

* `GET /_matrix/client/v3/sync` honours `use_state_after` (Matrix v1.16): with it true each joined and left room
  carries `state_after` and no `state` (ADR-0818, ADR-0819, ADR-0820).
* The cross-release upgrade fixture `tests/fixtures/upgrade/1.0.3/`, written by the 1.0.3 release, is opened, taken
  through migration 002 and served on SQLite and PostgreSQL by the `[fixture]` scenarios (ADR-0216).
* MatrixRTC transport discovery (MSC4143): `server.rtc.livekit.service_url` is advertised as a `livekit` transport
  on `/rtc/transports`, `/versions` and the well-known document (ADR-0822).
* `server.turn.uris` lists several TURN URIs for `GET /voip/turnServer`, in order; `server.turn.server` still works and
  both together are refused (ADR-0821).
* The `use_state_after` scenarios asserting project choices, not spec rows, moved from the conformance suite to
  `tests/integration/test_sync_state_after_flow.cpp`.

## Security Fixes

* None.

## Bug fixes

* `use_state_after`: the state anchor at `since` is a binary search of the room's index, so a client back after a long
  absence no longer walks every row it missed under the runtime lock.
* `use_state_after`: a room joined and left inside one sync window now gets its whole readable state as of the leave in
  `state_after`, not a delta that hid the create event, power levels and join rules (ADR-0820).
* The sync row of `docs/todos/capability-gaps.md` no longer says a limited sync gives no gap state, and tracks the
  `state_after` limit after a state fork (ADR-0819).
* Tests: the upgrade fixture scenarios prove the 1.0.3 sync token stays incremental and its epoch survives
  migration; scratch files are uniquely named; a missing JSON field fails one scenario, not the binary.

## Release notes

1.1.1 adds `use_state_after` to `/sync`, `server.turn.uris` and MatrixRTC transport discovery. The new keys
(`server.turn.uris`, `server.rtc.livekit.service_url`) are optional; no configuration change is needed. Group calls
still need your own LiveKit SFU and `lk-jwt-service`, and delayed events (MSC4140) are not implemented. Known limit
of `use_state_after`: after a state fork at the client's `since`, a key that state resolution later flips back to the
value recorded at `since` is not sent in `state_after`; a client repairs itself with `full_state=true` (ADR-0819).

# Version 1.1.0

## Features

* A built-in OAuth 2.0 API, which Element X needs to create accounts, planned in `docs/todos/oauth-2-0-api.md`
  (ADR-0812 to ADR-0816).
* Strict form-body and `Cookie` header readers and a `__Host-` `Set-Cookie` builder in `core`, which the OAuth 2.0
  pages and endpoints read and write with (ADR-0817, ADR-0766).
* A module `oauth` of pure OAuth 2.0 building blocks the endpoints call: PKCE `S256` and the scope parser
  (ADR-0768, ADR-0769).
* A strict URI reader, redirect URI rules with byte-exact matching, and RFC 7591 client metadata validation with a
  canonical form (ADR-0770, ADR-0771).
* The one HTML page renderer, which accepts only escaped text, and the headers every page carries (ADR-0772).
* `crypto::sha256` for protocols that name SHA-256.
* `server.oauth.enabled` serves the OAuth 2.0 server metadata at `auth_metadata` and its MSC2965 path; off, both
  answer 404. The issuer is `server.public_baseurl`, endpoints sit under `/_merovingian/oauth2/` (ADR-0773, ADR-0775).
* `server.oauth.legacy_api_enabled`, `server.oauth.device_grant_enabled` and `server.oauth.hand_off_redirect_allowlist`
  (https origins or bare private-use schemes, never prefixes) are parsed and checked; all need a restart (ADR-0774).
* With OAuth on, `server.public_baseurl` must be an https URL with a host and no query, and
  `server.sso.authorization_url` is refused.
* Migration 002 adds the `oauth_clients` and `oauth_sessions` tables, hydrated on both backends; deleting a device
  deletes its OAuth session in the same transaction (ADR-0776, ADR-0778).
* The retention sweep deletes OAuth clients with no session unused for 30 days, never one with a session, and a
  client's last use is written at most once a day (ADR-0777).
* `POST /_merovingian/oauth2/register` registers OAuth 2.0 clients (RFC 7591); the client ID is a keyed hash of the
  accepted metadata, so a repeat registration is the same client (ADR-0779, ADR-0781).
* At most 10000 OAuth clients are held: at the cap idle ones go least recently used first, else 503 (ADR-0780).
* `/_merovingian/oauth2/*` and `/_merovingian/account*` take the `auth_sensitive` rate limit; `201 Created` has its
  reason phrase.
* In-memory, hashed, bounded OAuth 2.0 pending authorisations and authorization codes that never evict a live entry;
  the sweep and the client cap keep a client that holds one (ADR-0782).
* The password check of `POST /login` and the account creation of `POST /register` are each one function, shared
  with the OAuth 2.0 pages; both routes answer as before (ADR-0783).
* OAuth 2.0 pages send `Referrer-Policy: same-origin`, get no CORS headers, and accept a form post only from this
  server's origin (ADR-0784, ADR-0785).
* `GET` and `POST /_merovingian/oauth2/authorize` serve the sign-in, account creation and consent pages and send the
  browser back to the client with an authorization code or an error (ADR-0787, ADR-0789).
* Every OAuth authorisation asks for the password; a sign-in is bound to its browser by a `__Host-` cookie and the
  form's pending identifier, at most 16 in progress per address (ADR-0787, ADR-0788).
* An approval judges the account again, is audited, and its redirect sends no referrer; it creates no device, token
  or OAuth session (ADR-0790).
* `POST /_merovingian/oauth2/token` serves the code grant (PKCE, exact redirect URI, one transaction) and the
  refresh grant, for public clients only; an OAuth access token always expires (ADR-0791, ADR-0792).
* `POST /_merovingian/oauth2/revoke` ends the session of an access or refresh token as `/logout` does, and answers
  200 for an unknown token (ADR-0795).
* A replayed authorization code ends only the session it produced; `POST /refresh` and the refresh grant each refuse
  the other kind of session, before the token is spent (ADR-0792, ADR-0793).
* Endpoints that ask for User-Interactive Authentication answer an OAuth session `403 M_FORBIDDEN` naming the
  account page; application services are not refused (ADR-0794).
* `GET` and `POST /_merovingian/account` serve the account pages: sign-in, devices, device sign-out, password
  change, deactivation and cross-signing reset approval, with all six spec actions advertised (ADR-0796).
* An account-page session lives a fixed 15 minutes in memory behind a strict `__Host-` cookie and a form token; its
  sign-in shares the `POST /login` throttle (ADR-0796).
* An OAuth session replaces its cross-signing keys through the `m.oauth` stage: one approval on the account page,
  valid 10 minutes, spent only by a stored upload (ADR-0797).
* Each account-page action calls the client API's own function; a page password change logs every session out and
  keeps the devices (ADR-0798).
* The `m.oauth` stage accepts a polling retry with no `auth` once approved, reuses the user's live UIA session, and
  also offers its pre-standard name `org.matrix.cross_signing_reset` (ADR-0799).
* A tooling test refuses a default member initialiser holding OAuth page text, which clang 18 checks only at run
  time (ADR-0800).
* `server.oauth.legacy_api_enabled=false` stops legacy logins and registrations; appservices register with
  `inhibit_login`, and sessions already issued carry on (ADR-0801).
* With OAuth on, `GET /login` prefers `m.login.sso`, whose redirect signs in on the built-in pages, confirms, and
  returns a single-use 30-second `loginToken` to `redirectUrl` (ADR-0802).
* `server.oauth.device_grant_enabled` serves the device authorization grant: `POST /_merovingian/oauth2/device`, the
  code page `/_merovingian/oauth2/link` and the device code grant, as RFC 8628 answers it (ADR-0804).
* Device sign-ins are held in memory, 4096 at most and 8 per address; five wrong codes block an address for the rest
  of ten minutes (ADR-0805).
* A device sign-in's consent page warns first that another device is being signed in, never creates an account, and
  one browser at a time answers a code (ADR-0806).
* The threat model and the security review checklist cover the OAuth 2.0 API: its pages, form posts, redirects,
  stores, sessions and logging, with the risks the ADRs accept.
* The OAuth 2.0 plan records phases 1 to 10 as done and lists what is still open: Element X, PostgreSQL and the
  upgrade fixture, QR-code login, the documentation site and `response_mode`.

## Security Fixes

* The query of a `/_merovingian/oauth2/*` or `/_merovingian/account*` request is never logged, so a state, code or
  login hint cannot reach the log (ADR-0786).
* Every password change, reset and deactivation now ends the user's account-page sessions and withdraws a
  cross-signing reset approval (ADR-0798).
* A response header that would frame the message (`Content-Length`, `Connection`, ...) or holds CR or LF now turns
  the response into a 500 instead of being written or silently dropped (ADR-0767).
* A password change, reset or deactivation now ends an OAuth sign-in already past the password, an unredeemed code
  and an unpolled device approval: they are refused, not granted (ADR-0807).
* An OAuth session's row now goes with the last credential of its device (a password change, reset, deactivation,
  refresh-token reuse or expiry), so its client can be evicted or aged out (ADR-0808).
* A cross-signing reset approved on a page that named the asking OAuth device can be used only by that device; the
  `m.oauth` URL now carries `device_id` (ADR-0809).
* A refused OAuth token or device request logs its `client_id` only when it names a registered client, so a caller
  cannot write text of its choosing into the log.
* A client URI host whose last label is a number to a browser (`app.0x7f`, the WHATWG rule) is refused (ADR-0771).
* A client name holding an invisible character (soft hyphen, zero-width characters, word joiner, BOM, tag characters
  and others) is refused, so two names cannot look alike (ADR-0771).
* The legacy SSO hand-off refuses a private-use scheme address with an authority, such as `com.example.app://host/`,
  which an allowlisted bare scheme never named (ADR-0802).
* The URI reader takes an IPv6 host only in the RFC 3986 grammar, not any run of hex digits, `:` and `.` (ADR-0811).

## Bug fixes

* An exception a client-server handler lets escape is answered `500 M_UNKNOWN` instead of closing the connection,
  and its log line names the route and type but never the message (ADR-0803).
* A handler's `Content-Type` spelled in another letter case no longer adds a second `Content-Type` to the response,
  and 302, 303, 409, 504 and other statuses now carry their reason phrase instead of `OK`.
* `merovingian-db-migrate --plan 1 2 --migrations` now plans only the files between the two versions, instead of
  every file in the directory.
* `POST /keys/device_signing/upload` asks for UIA only to change held keys: a first upload or a repeat of the held
  keys succeeds without it, and an application service never needs it, as the spec says (ADR-0794).
* The code grant names the session a replayed code ends before it commits, so no step that can fail follows the
  commit (ADR-0792).
* An exception escaping the authorisation, device link, account or SSO hand-off page is answered with an HTML error
  page under the pages' headers, not JSON (ADR-0810).
* The OAuth refresh grant lists a device after a restart with its stored display name, not its device ID.
* `POST /refresh` now does the same, through the function the refresh grant uses: a device it lists again after a
  restart keeps its stored display name.
* The server builds on FreeBSD again: the exception type name of ADR-0803 now includes `<typeinfo>`, which FreeBSD's
  `cxxabi.h` does not.
* A native client on an `http://[::1]` redirect URI completes its sign-in: CSP cannot name an IPv6 host, so
  `form-action` gets `http:` for it (ADR-0811).
* The hand-off confirmation page shows the destination's port, so two loopback applications are told apart.
* The page queries of `/authorize`, `/link`, `/account` and the SSO redirect read a bare name or an empty field as
  not sent, as RFC 6749 section 3.1 asks, instead of refusing the request (ADR-0817).
* The device and token inserts of a login, a grant and a refresh share one statement each; the SQL is unchanged.
* `POST /register` works again on FreeBSD's 64 KiB locked-memory limit: the OAuth client ID key is derived per
  registration, not locked for life, and an unreadable token file logs `registration.token_file_unusable` (ADR-0779).
* The FreeBSD rc.d script sets the service's locked-memory limit itself (`merovingian_limits`, default `-l 128m`),
  so the room for secrets no longer depends on the login class; `rc.conf` can override it.
* The PostgreSQL role tests remove the whole schema, not only the v1 tables, before they bootstrap it again: the
  tables of migration 002 were left behind and the next open failed creating them.
* The compile-time checks of `HtmlLiteral`, `HtmlName` and `PagePath` throw `std::logic_error`, not a string
  literal, so a check that does run at run time is caught as a standard exception.
* The percent-escape decoders of `FormFields` and `ParsedUri` advance by the bytes each branch read, and
  `ClientMetadata::validate` and `ParsedUri::read` say why each step is there (CodeQL).
* `PendingAuthorisationStore::find` and `record_user` no longer name a hash they do not use; twelve long OAuth
  test scenarios gained comments and three test helpers were tidied (CodeQL).

## Release notes

1.1.0 is in development. A configuration that sets any `server.oidc.*` key is now refused at start-up: remove those
keys and set `server.oauth.enabled` instead (ADR-0816). The authorisation, token and revocation endpoints and the
account pages at `/_merovingian/account` are served; a user signed in through OAuth changes a password, signs out a
device, deactivates the account or approves a cross-signing reset there. The device authorization grant is off by
default; turn on `server.oauth.device_grant_enabled` only if your users sign in devices without a browser. 1.1.0
migrates the database: on first start it applies migration 002, which adds two empty tables and changes no existing
one. A 1.0.x server refuses the migrated database, so back it up before upgrading if you may need to go back.
# Version 1.0.3

## Features

* `docs/release-process.md` and the production milestone record that 1.0.1, like 1.0.0, was tagged without a green
  Complement run, and that the 1.0.0 GitHub release is withdrawn (ADR-0744).

## Security Fixes

* None.

## Bug fixes

* A backfill recovery asks the origin for a listed state event at most once: a later state snapshot listing one the
  origin already refused ends without asking, so it is fetched and logged once, not once per gap (ADR-0760).
* A remote profile lookup for a server that just gave no answer is answered 502 at once for the next 60 s, so client
  lookups to a dead server no longer each hold an outbound slot for the whole deadline (ADR-0761).

## Release notes

1.0.3 cuts repeated federation work and log noise seen on a production server: a refused history event is asked for
once per recovery, and a server that gives no answer to profile lookups is left alone for a minute. No configuration
change is needed. 1.0.1 was also tagged without a green Complement run, and the 1.0.0 GitHub release is withdrawn
because it ships the vulnerabilities 1.0.1 fixes; a 1.0.0 server should upgrade.

# Version 1.0.2

## Features

* `server.http.client_outbound_max_per_client` sets how many remote calls one client address may have in flight,
  1..128, never above `request_threads / 2`. The default is 3, up from a fixed 1 (ADR-0751).
* Agents review changes with `.agent/skills/merovingian-review/`, which checks module invariants, past defect classes,
  tests and the CHANGELOG, docs, ADR and version obligations, citing the binding docs (ADR-0754).
* `python build.py vm` builds and tests on a Linux or FreeBSD VM over ssh, sending only changed files; it copies
  `testlog.txt` back to `build-vm/`. `scripts/remote-host-setup.sh` prepares the VM (ADR-0752).
* `python build.py vm --vm <name>` uses the `[vm.<name>]` settings and `build-vm-<name>/`, so one machine can drive a
  Linux VM and a FreeBSD VM (ADR-0752).
* `--jobs <n>` on `build-linux.sh`, `build-bsd.sh`, `build.py linux` and `build.py bsd` caps compile jobs and tests
  (ADR-0752).

## Security Fixes

* A resident's make_join, make_leave or make_knock template can no longer put signatures or hashes of its choosing
  into this server's membership event; they are dropped before signing, and an unparseable join is refused (ADR-0745).
* Every fix under Bug fixes keeps the audit fix it touches. Each one is narrowed to the case the spec requires, and is
  covered by tests that cover the refusal as well (ADR-0745 to ADR-0751).

## Bug fixes

* A first join into a restricted room stores the resident's co-signature, verified exactly as for a join through
  another resident, so it is no longer refused as unauthorised; an invalid one is still refused (ADR-0745).
* A first federated join stores the join's signatures in its `event_signatures` rows as well as its JSON, the
  co-signature of a restricted join included; they were left empty, so a worker's snapshot had none (ADR-0745).
* A threaded receipt is accepted for an event whose relation chain reaches the thread root within 3 hops, such as a
  reaction to a reference of the root (ADR-0746).
* A remote user who is joined, invited or knocking can leave, or reject an invite, through this server after its last
  local member has left; strangers are still refused (ADR-0747).
* A federation read of a room, such as `/event_auth`, is answered by main while the worker is reloading the room, so
  an event sent a moment ago is no longer reported as missing (ADR-0748).
* So are a remote user's `make_leave` and `make_knock`, so rejecting an invite a moment after it arrives builds a
  leave that names the invite, and it is no longer refused with 403 (ADR-0759).
* A remote server's join, knock, leave or PDU for a room created a moment ago is served by main until the
  federation worker has loaded the room, so it is no longer refused under a guessed room version (ADR-0756).
* So is a room the worker's start-up copy left out, a room first changed while the worker's channel was down, and a
  whole `/send` transaction when any room it names is one of these, not only its first (ADR-0756).
* Every worker shard now reloads every changed room, and main tracks each shard's copy, so a `/send` naming rooms
  of several shards is judged by one worker on current copies, never sent to main for that (ADR-0758).
* `docs/architecture.md` described the worker's room reload twice, once in a pre-1.0.1 form with a database read; it
  now describes it once, through main, with main's providers under `main_store_read_lock` and `/hierarchy` on main.
* Outbound federation delivery never reuses a cached discovery failure, so a queued message reaches a server at the
  first retry after it comes back, including after this server restarts (ADR-0749).
* The Complement image allows cleartext appservice URLs on `localhost`, where a Complement blueprint registers one;
  the server's own rule and default are unchanged (ADR-0750).
* Tests name their scratch files uniquely and check each write, so a second account or a concurrent run on the
  same machine no longer reads another run's leftover appservice registration and fails (ADR-0753, ADR-0755).
* Unit tests now cover a relation chain that stops short of the thread root (ADR-0746) and a `/send` body that names
  no room (ADR-0756); only the cases that succeed were covered before.
* Two Complement tests whose expectations contradict the spec are expected failures in the skip list: an MXC-only
  `avatar_url` (F-63, ADR-0406) and an omitted `end` at the start of a room (ADR-0470).
* `build.py linux --hardening` and `build.py bsd --hardening` work: both build scripts used to refuse the option they
  were passed (ADR-0752).
* The live-binary startup test runs as a non-root user on the BSDs too: off Linux it accepts the unsandboxed worker,
  as the startup hardening gate does (ADR-0041). It used to fail there.
* `docs/hardening.md` said `federation.worker.apply_hardening=false` alone runs the worker on FreeBSD and OpenBSD;
  it needs `federation.worker.allow_without_landlock=true` too. It now lists the worker's hardening steps in order.
* On a host with an installed system config, the `--dry-run` smoke tests read the example config and the
  default-summary test is skipped, not failed: the server reads that config instead of its defaults (ADR-0752).
* `build.py vm` resends a file an interrupted sync had deleted, and a retry after a sync interrupted inside a new
  directory succeeds, even when the local files changed in between (ADR-0752).
* The VM setup steps in `docs/dev-environment.md` pass the setup key to `scp` and `ssh`, which do not read `vm.ini`.
* A hardened FreeBSD or OpenBSD build links as a PIE however it is built, not only as a package, and the ELF hardening
  check reads the BSDs' `readelf`, so FreeBSD's release evidence no longer reports PIE and BIND_NOW missing (ADR-0757).

## Release notes

1.0.2 fixes the Complement regressions that followed the 1.0.1 security audit fixes. No configuration change is
needed. A remote member's own leave is now admitted in a room with no local member, which ADR-0591 had refused.
One client address may now have three remote calls in flight instead of one; set
`server.http.client_outbound_max_per_client=1` to keep the old limit. Windows developers can build and test on a
Linux or FreeBSD VM with `python build.py vm` instead of WSL.

# Version 1.0.1

## Features

* The BSD packages install `config/merovingian.conf.bsd.example`, a BSD edition of the example config: secret files
  under each package's own configuration directory and the SQLite path in `/var/db/merovingian` (ADR-0738).
* CI builds and tests RHEL 10, openSUSE Leap 16 and Tumbleweed, Fedora 44 and 45, Ubuntu 26.04 and 26.10, Debian 13,
  FreeBSD 15, OpenBSD and NetBSD, each image pinned by release, never `rolling` or `latest` (ADR-0742).
* `latest` and every tag ship the same x86_64 packages, built by `packages.yml`, hardened and named for their platform
  (`-debian13.deb`, `-freebsd15.pkg`, `.tumbleweed`, ...); Debian 12 is not packaged (ADR-0742).
* CI joins the runner queue in three tiers: analyses, then build and test jobs, then package jobs (ADR-0743).

## Security Fixes

* The federation worker opens no database on either backend: main sends it the rows it reads, each room only under a
  permit main issued, so a taken-over worker can no longer block main's writes (C44, ADR-0733 to ADR-0736, ADR-0739).
* An IPC frame that cannot be written whole ends the channel, so the supervisor replaces the worker instead of keeping
  one whose stream is broken (ADR-0734).
* A spawned worker no longer shares the server's terminal: its seccomp profile kills `TIOCSTI` and `TIOCLINUX`, and it
  runs in its own session with `/dev/null` as stdin (NV-1, ADR-0731).
* The documented release provenance check pins the release workflow and the tag, so an attestation made by a branch or
  pull-request run no longer passes it (NV-2, ADR-0732).
* One client address can no longer fill the pending-connection budget, and a readable connection waits a bounded time
  for a worker (C01, ADR-0719).
* A slow federation destination can no longer hold the outbound queue and every delivery thread (ADR-0720), and a slow
  push gateway no longer holds the delivery reserve (ADR-0721).
* One event's push badges share one rule-evaluation budget, and push rule key paths are charged to it (ADR-0722,
  ADR-0723).
* A directory search parses a bounded number of bytes (ADR-0724).
* Abandoned `make_join` candidates stop making calls, use few threads and keep holding the client's slot (ADR-0725).
* `POST /delete_devices` is capped and finds devices by index (ADR-0669).
* A client key claim is capped and merges a remote answer in linear time, and a key query reads the user's device keys
  by index (ADR-0670, ADR-0671).
* Key signature uploads commit in one transaction and use indexes (ADR-0672).
* A key backup's etag no longer rehashes the whole backup, and a backup session has a size limit (ADR-0673).
* A device's to-device queue is shared out per sender (ADR-0674).
* A backfilled event is recognised as stored by index, and an `/event_auth` answer is capped (ADR-0705).
* A remote join no longer re-sends every local device list (ADR-0706).
* Remote invites are capped in bytes per sending server and in all, and a user's knocks are capped in bytes (ADR-0707,
  ADR-0708).
* A resident server's membership template can no longer add content that this server then signs (ADR-0709).
* A remote server can no longer get `unsigned` past the strip with an escaped key (ADR-0710).
* Federation reads of main's store hold the runtime lock, and main answers federation hierarchy requests (ADR-0711,
  ADR-0712).
* Choosing a signing key no longer copies every cached remote key (ADR-0713).
* Composing an event reads its own room's state by key instead of walking every room's state (C35).
* State resolution reads each auth event once instead of copying and searching it per conflicted event (ADR-0693).
* The state before an event is resolved and stored once per distinct set of prev groups (ADR-0694).
* Senders without power share one cap on a room's forward extremities,
  `security.federation.state_resolution.max_unprivileged_state_tips` (default 128) (ADR-0695).
* A federated state event's commit no longer lets a local write in between, so memory and the database cannot disagree
  on a room's current state (ADR-0696).
* A room's state revision moves after its state row is written, so a cached `send_join` plan cannot serve superseded
  state (ADR-0697).
* A federated join commits its answer, auth chain and members in a few transactions, writing the auth chain with the
  runtime lock released (ADR-0714).
* A sliding sync connection keeps a bounded number of bytes, and a room timeline stops after a fixed number of rows it
  does not take (ADR-0663, ADR-0664).
* Sliding sync list filters and the notification sort no longer scan whole tables per room (ADR-0665, ADR-0666).
* Receipts are indexed by room and user, a threaded receipt must belong to its thread, and a receipt EDU commits in one
  transaction (ADR-0737, ADR-0652).
* The ACL checks of one request share a step budget (ADR-0653).
* Classic sync reads each room's own rows, and a room past the room cap still gets its news (ADR-0654, ADR-0658,
  ADR-0659).
* Unread counts parse a bounded number of bytes, and `/context` and `/initialSync` stop at an examination budget
  (ADR-0655, ADR-0656).
* A sync filter's lists are capped at 100 entries (ADR-0657).
* OpenID tokens are looked up by hash and capped at 32 per user (ADR-0681, ADR-0682).
* One user can no longer void another user's user-interactive authentication session (ADR-0683).
* The validation session cap counts per client, not per reverse proxy (ADR-0684).
* The owner of an address can always use a password reset code, however many sessions others open for it (ADR-0685).
* Reporting no longer reads the audit log and is limited per user (ADR-0686).
* A policy rule change and its audit row commit together (ADR-0687).
* An application service's exclusive alias namespace also blocks deleting an alias in it (ADR-0688).
* A user at their media quota learns nothing about which files other users have stored (ADR-0689).
* Evicting from the thumbnail cache no longer scans it under the global lock (ADR-0690).

## Bug fixes

* The keep-alive cap test no longer aborts the BSD integration test binaries, and the IPC write-failure test holds on
  NetBSD and OpenBSD.
* The federation worker test no longer passes its open-descriptor check without looking when `/proc/<pid>/fd` cannot be
  read; it skips visibly there.
* The snapshot reader pool test now builds on FreeBSD and OpenBSD: it used `std::jthread`, which their libc++ lacks.
* The stale-ACL worker test fails main's room snapshot read by hiding a table, not the database file, which the
  readers opened at start keep open (ADR-0739).
* The C44 worker test finds the worker on NetBSD by `ps -o ucomm`: `comm` is the worker's full path there, cut at 79
  columns; it lists the children it saw when the count is wrong.
* The reset-mail daily cap test waits for each background send to end, so a slow host no longer hits the cap of eight
  sends in flight and leaves a session without a code.
* The sync row-index tests prove a counter rose by comparing it, not by an unsigned difference compared to zero, which
  can only test inequality and would wrap if the counter fell.
* The commit-window test waits out the server's background writes when it reads the database, and fails on a read
  error instead of taking it for a missing row; under ASan a busy read made it report no topic at all.
* The RPM specs build with `--buildtype=release`, as every other package does, and their comment escapes `%%meson`,
  which RPM expands even on a comment line.
* `SHA256SUMS` names each asset as published, not `packages/<file>`, so `sha256sum --check --ignore-missing` checks
  the downloaded files instead of none.
* The Complement publisher attaches the tested `-debian13.deb` as `-debian.deb`, beside the tag's own Debian build,
  and refuses a package name without a Debian release number.
* The static tarball's install steps put the federation worker in `/usr/libexec/merovingian`, the path the `/usr`-prefix
  build looks in, not `/usr/local/libexec`; `release-process.md` lists what the tarball holds.
* CI checks the signer and source ref for the tagged and rolling release instructions, and the join test checks that
  the client-outbound slot is released after the `make_join` worker finishes.
* The attestation recipe check skips local dot-directories, such as other worktrees, which CI never has.

## Release notes

1.0.1 fixes the 49 confirmed findings of the security audit of the 1.0.0 release candidate (run 3, at d9b93005; nine
high, all availability) and hardens two of the four findings that needed validation. **Upgrade:**
`federation.worker.database_uri_file` and `federation.worker.allow_shared_database_credentials` are now refused at
start-up, so remove them from a PostgreSQL deployment first; the worker's database role can then be dropped
(ADR-0736). The changelog now starts at 1.0.0 and uses the format in `docs/versioning.md` (ADR-0740, ADR-0741). A
tag now ships exactly the `latest` package set (ADR-0742).

# Version 1.0.0

## Features

* Versions from 1.0.0 are `MAJOR.MINOR.BUILD`, and a `v*` tag publishes a full release (ADR-0647).

## Security Fixes

* None in this version: the fixes of the release-gate security audit (run 2, at 279d4a0b) shipped in 0.12.91 to 0.12.93.

## Bug fixes

* `release.yml` installs `libcurl4-openssl-dev` in the hardened Linux tarball job; the first `v1.0.0` run had failed
  and published nothing. The `v1.0.0` tag moved to the fix without a version bump (ADR-0651).
* The release workflow test requires each release job to install a package for every pkg-config module its build
  script checks, and the expected-skips test no longer counts a `--skip-job` that appears only in a comment.

## Release notes

Merovingian 1.0.0 is the first production release. Known limitations: it was tagged without a green Complement run (a
waiver for this release only, ADR-0648); SSO login cannot complete; `POST /account/deactivate` ignores `erase`; the
aarch64 seccomp filters were not run on a real kernel; no pre-1.0 database is supported (one from 0.12.46 or earlier is
refused at start-up); and until the owner restricts the `release` environment to `main` and `v*` tags, repository
secrets remain readable by it. Only the latest 1.x release is supported (`SECURITY.md`).
