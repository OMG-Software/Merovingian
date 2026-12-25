# One send-to-device request names at most 256 remote servers that share no room with the sender

* Status: accepted
* Date: 2026-12-22

Technical Story: security audit run-1, the finding on `PUT /sendToDevice` and the outbound queue (M-19)

## Context and Problem Statement

A client may address `PUT /sendToDevice` to any user of any server, also to servers that share no room with it or that
do not exist. Each server takes a place in the outbound queue of 4,096 transactions that all users share. One request
with 4,000 invented servers filled it, and nothing that other users sent left this server until those places were free
again. [ADR-0901](0901-the-rows-of-one-key-upload-key-claim-or-send-to-device-request-are-one-transaction.md) asks for
one transaction for each request, but the handler made one commit for each server. How much of the queue may one
request take?

## Considered Options

* A limit of 256 servers that share no room with the sender, refused with 413
* A limit of 256 servers of any kind
* Send only to servers that share a room with the sender
* Take the first 256 servers and leave out the rest

## Decision Outcome

Chosen option: the first.

* `max_send_to_device_strangers` is 256, a sixteenth of the queue and the share that one destination may hold
  (ADR-0177). It counts the servers of a request on which no user that the request names is joined to a room the
  sender is joined to.
* A server with a named user who shares a room is not counted. Every message the user sends to that room goes to it
  anyway, so naming it here gives the user no more of the queue than a message does.
* The handler counts before it stores or queues anything, and only for a request that names more than 256 servers. A
  request over the limit is answered with 413 `M_TOO_LARGE`, and its transaction ID is not used up.
* It reads the memberships of the users the request names, stops at the 257th stranger, and reads at most 100,000 rows
  (`max_stranger_check_rows`); a server that is left then counts as a stranger. It does not read the members of the
  sender's rooms: with ten rooms of 50,000 members that took 38 ms under the runtime lock for a request that was
  refused, and a refused request can be repeated.
* Only a name that `federation::server_name_is_valid` accepts is counted. A message to any other name is dropped: no
  server can receive it.
* All transactions of the request go to the dispatch worker with one `enqueue_batch`, which makes one commit.
* When the queue refuses some of them, the answer stays 500, with nothing stored for local devices and no transaction
  record (ADR-0164). The accepted ones stay queued. A retry sends them again with the same `message_id`, and the
  receiving server drops a repeat.

A limit for servers of any kind was the first version of this decision, and would stop honest clients. matrix-nio and
Element Web send to 20 recipients in a request and matrix-rust-sdk to 250, but mautrix-go, which many bridges and bots
use, sends the key of a room to the devices of all its members in one request (`encryptAndSendGroupSession`). In an
encrypted room with more than 256 servers it could not send at all.

To send only to servers with a shared room would refuse messages that the specification allows, such as the
verification of a user before a room exists. To leave out servers silently would lose encryption keys while the
client is told that they were sent.

### Positive Consequences

* One request takes at most a sixteenth of the queue for servers the user has nothing to do with, and one commit.

### Negative Consequences

* A client with more than 256 such servers in one request must split it. The error says so. This includes servers whose
  users are invited to a shared room and have not joined.
* The limit is for one request, so sixteen requests can still fill the queue. ADR-0621 does not prevent that: it treats
  a destination that was never tried as a live one. ADR-0946 and ADR-0947 do, with shares of the queue for destinations
  that never answered. The finding is closed only by both parts.
* A server that shares a room counts all the same when the request names only other users of it.
* When the named users are in very many rooms, the limit of 100,000 rows makes servers strangers that are none. A room
  key for one device takes about 1.3 KB, so a request of 1 MiB (`server.client_api.max_body_size`) reaches at most some
  800 servers, and each named user may then be in 120 rooms. An operator who raises the body limit much lowers that.

## Links

* Refines [ADR-0164](0164-send-to-device-commits-its-local-messages-and-txn-id-together.md) and
  [ADR-0336](0336-enqueue-a-to-device-batch-in-one-pass-and-cap-a-requests-deliveries.md)
* Follows [ADR-0901](0901-the-rows-of-one-key-upload-key-claim-or-send-to-device-request-are-one-transaction.md) and
  [ADR-0441](0441-an-events-outbound-transactions-are-queued-in-one-commit.md)
