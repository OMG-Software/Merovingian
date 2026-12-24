# An ID a client chooses is at most 255 bytes before it is stored

* Status: accepted
* Deciders: James Chapman
* Date: 2026-12-22

Technical Story: security audit, key backup rows and key signatures under IDs of nearly 1 MiB

## Context and Problem Statement

[ADR-0338](0338-bound-the-shape-and-size-of-uploaded-keys.md) and
[ADR-0673](0673-a-key-backup-etag-comes-from-an-incremental-content-digest-and-a-session-has-a-size-limit.md) limit the size of
a stored key, signature or backup session, and conclude that a user's stored bytes are bounded by that size times the number of
rows. The IDs that name the row were not counted: the room ID and session ID of a backup session, the target user ID and key ID
of a signature, and the type of an account data row could each be as long as the request allows. Every row repeats its room or
user ID, and memory holds it in the row and again in the indexes, so a 1 MiB body with one long room ID and thousands of short
sessions cost thousands of MiB. How long may such an ID be?

## Considered Options

* 255 bytes, refused before anything is stored
* Count the ID in the row's size limit
* Accept only an ID of the correct grammar

## Decision Outcome

Chosen option: "255 bytes, refused before anything is stored", with `400 M_INVALID_PARAM`. The specification limits a user ID, a
room ID and an event's `type` to 255 bytes, and the server already holds one-time key IDs, transaction parts and tag names to
the same number. It applies to:

* `PUT /room_keys/keys`, `/room_keys/keys/{roomId}` and `/room_keys/keys/{roomId}/{sessionId}`: each room ID and session ID, in
  the path and in the body;
* `POST /keys/signatures/upload`: each user ID and each key or device ID;
* `PUT .../account_data/{type}`, global and for a room: the type;
* `PUT /rooms/{roomId}/redact/{eventId}/{txnId}`: the event ID, which is part of the stored transaction record's scope;
* `POST /join/{roomIdOrAlias}`, `/rooms/{roomId}/join` and `/knock/{roomIdOrAlias}`: the room ID or alias, which a join
  or knock through another server stores;
* `PUT /admin/safety/policy_rules/{scope}/{entity}` and `POST /admin/safety/review/{targetType}/{targetId}`: a room ID, user ID
  or server name. A media ID is exempt: the specification gives it no limit, and an administrator must be able to block every
  item. The request line (at most 8 KiB) limits it, and only an administrator can write such a rule.

The other path parts that are stored had this limit already, or must name something that exists: the event type and the
transaction ID of `/send`, `/sendToDevice` and `/delayed_event`, a state event's type and key, a tag, a profile key, a push rule
ID, a room alias and a receipt's event ID are at most 255 bytes; a room, a device and an application service network must
be known.

The whole request is refused, as it is for a session or key that is too large. The statements in ADR-0338 and ADR-0673 about the
bytes a user can store are true with this limit, and were not before it.

### Rejected: count the ID in the row's size limit

A 16 KiB ID repeated in 500,000 rows is still 8 GB.

### Rejected: accept only the correct grammar

A client may back up keys of a room whose ID an old server chose freely. Refusing it would lose the user's keys, and the length
is what costs memory.

### Negative Consequences

* A row with a longer ID that an earlier version stored is deleted at the next start of the server
  ([ADR-0899](0899-harmful-stored-rows-are-deleted-by-sql-at-every-start-before-the-tables-are-loaded.md)).
  For a key backup, only a copy of the database made before the update brings it back.
