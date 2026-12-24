# A join is refused when a setting that protects the room cannot be verified

* Status: accepted
* Date: 2026-12-24

Technical Story: CASA gap G11 (requirement 3.1.3), closed by the owner's decision of 24 December 2026. Refines
[ADR-0927](0927-a-federated-join-holds-its-outbound-slot-to-the-end-and-has-one-deadline.md) and
[ADR-0369](0369-a-send-join-answer-is-judged-by-the-receipt-checks-from-its-own-events.md).

## Context and Problem Statement

An event of a `send_join` answer is dropped when its signature cannot be checked, and the join went on unless it depended
on that event. The settings of a room are often made by an admin of another server than its creator. With that server
down, the join was answered 200 and the room stored without its encryption, its server ACL or its history visibility.
Apps then took the room for an unencrypted one and sent plain text, this server accepted servers that the ACL denies, and
history counted as `shared`. Nobody was told, and no attack was needed.

## Considered Options

* Refuse the join, for the client to try again
* Join, and tell the user or the operator
* Take the event unverified, or get the key from a notary server

## Decision Outcome

Chosen option: refuse the join. It is answered 502, the reason names the types that are missing, and nothing of the room is
stored. The log has one `room.join.protection_not_verified` for each, with the room, the type and the server of the member
who set it.

* **Three types count** (`protecting_settings`): `m.room.encryption`, `m.room.server_acl` and `m.room.history_visibility`, each
  with an empty state key. Without one of them the room is open where its members closed it. The loss of another setting, such as
  a name or a topic, protects nothing and still does not stop a join. The create event, the power levels and the join rules
  are needed to authorise the join, so their loss refused it before.
* **Whatever the reason.** The setting was in the `state` of the answer and is not in what the checks keep: no key, a
  signature that does not verify, a server that the operator denies, an event the room's rules do not allow, or one that rests on
  such an event. An honest resident lists none but the first, and to tell them apart would only add a way round the rule.
* **Their keys are asked for with those of the events the join depends on**, the first turn of ADR-0927, because now it does.
  Behind the other settings, one moderator could set enough of these with keys of silent servers to use up the time, and so
  stop every join.

### Positive Consequences

* A room is not joined with less protection than the resident's answer gives it.

### Negative Consequences

* While the server of the member who made such a setting cannot be reached, nobody of this server can join the room, unless this
  server holds the key already. If that server is gone for good, an admin of the room must make the setting again.
* The refusal comes after the resident has accepted the join. Until the user joins, or an admin removes them, other servers show
  the user as joined. This is so for every refusal of an answer (ADR-0369).
* A resident that lies can leave a setting out of its answer, or give it redacted, and this server cannot tell. A user must trust
  the server they join through for that.
* Rooms joined by an earlier version keep what they have. Leaving and joining again repairs one.

## Pros and Cons of the Options

### Join and tell somebody

* Good, because the room can be used at once.
* Bad, because the protocol has no way to tell a user, and the first message may be sent before an operator reads a log.

### Take it unverified, or ask a notary

* Bad, because an unverified event lets the resident set the ACL and the visibility of the room in another server's name.
* Bad, because this server asks no notary for keys (ADR-0297).
