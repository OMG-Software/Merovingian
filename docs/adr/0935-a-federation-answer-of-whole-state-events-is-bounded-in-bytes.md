# A federation answer of whole state events is bounded in bytes and holds one event's tree at a time

* Status: accepted
* Deciders: James Chapman
* Date: 2026-12-22

Technical Story: security audit run-1, M-08 (a read of a room's state has no limit in bytes)

## Context and Problem Statement

`GET /state/{roomId}` and `GET /event_auth/{roomId}/{eventId}` answer with whole events. ADR-0364 and ADR-0284 bound how
many: 65536 and 10000 in the auth chain, 65536 in the state. A stored event can be 64 KiB, so the counts allow
several GiB. Both functions also parsed every event and kept all the trees until the answer was written. A tree takes 23
to 64 times the memory of its text (ADR-0909). A server with one user in a room of padded state events could so exhaust
the memory of the process that answers.

## Considered Options

* Refuse an answer over a fixed number of stored bytes, before any parse, and write the rest one event at a time.
* Write one event at a time without a limit.
* A key in the configuration for the limit.
* Leave events out, or answer with the first part.

## Decision Outcome

Chosen option: the first.

* `max_state_answer_event_bytes` is 64 MiB. It counts the stored JSON of every event in every list of the answer, so an
  event that is state and in the auth chain counts twice, as it is sent twice.
* 64 MiB is the default of `security.federation.join_response_max_size`, the cap of this server's own `send_join`
  answers (ADR-0366). Those carry the same two lists, so a room that can be joined can also be read.
* More is `RoomReadStatus::too_large`, 502 `M_TOO_LARGE`, as for a chain over its count. The specification says "the
  full set" and has no field that marks an answer as cut.
* Each event is parsed, written into a `canonicaljson::SerializedArrayWriter` and freed before the next. The answer
  costs its text twice, once in the arrays and once in the body, and one tree.
* `/state_ids` keeps only its limit in events. It carries IDs, and a server refused here can use it with `/event`.

One tree at a time without a limit was rejected: the text alone can be GiB. A key was rejected because nobody needs to
raise the limit without `join_response_max_size`, whose documentation is about joins, and every key is one more way to
remove a protection. A cut answer was rejected for the reason ADR-0284 gives.

### Negative Consequences

* A room whose state and auth chain are over 64 MiB, about 90,000 members with ordinary member events, can be read only
  through `/state_ids` and `/event`.
* A request still parses up to 64 MiB of events under the store's read lock, one after the other. There is no common
  limit for several such requests at the same time.

## Links

* Refines [ADR-0364](0364-a-state-answer-whose-auth-chain-is-over-the-bound-is-refused.md)
* Refines [ADR-0284](0284-an-auth-chain-longer-than-the-bound-is-refused.md)
* [ADR-0366](0366-a-send-join-is-refused-before-it-is-stored-when-its-answer-cannot-be-delivered.md)
* [ADR-0909](0909-a-response-may-carry-serialised-json-that-no-signature-accepts.md)
