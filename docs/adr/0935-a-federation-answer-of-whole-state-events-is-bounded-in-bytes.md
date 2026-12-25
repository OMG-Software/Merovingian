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
* The answer needs a permit for twice its text from `core::ParseMemoryGate::process_wide()`, the budget for what other
  servers send (ADR-0910), before one of the events it carries is parsed. It holds the permit until the body is made.
  Without room for it the answer is `RoomReadStatus::busy`, 503 `M_UNAVAILABLE`: the shortage is this server's own, so
  nobody is charged for it. The budget for the answers to this server's own users (ADR-0932) is not used, or other
  servers could keep users from their data.
* The state before an event with several `prev_events` comes from what was recorded for it (ADR-0936). When that does
  not tell it, `/state` and `/state_ids` resolve it, and first ask the same budget for the trees that takes: 64 times
  the text of the states and of their auth chains, once for each distinct state and three times more, for the parsed
  event and those of the unconflicted and the resolved state. Measured: five trees of each event for two states. A
  refusal is `busy` with nothing parsed. This permit is given back before the one for the answer is asked for, so no
  request holds one while it wants another.
* `/state_ids` keeps only its limit in events. It carries IDs, and a server refused here can use it with `/event`.

One tree at a time without a limit was rejected: the text alone can be GiB. A key was rejected because nobody needs to
raise the limit without `join_response_max_size`, whose documentation is about joins, and every key is one more way to
remove a protection. A cut answer was rejected for the reason ADR-0284 gives.

### Negative Consequences

* A room whose state and auth chain are over 64 MiB, about 90,000 members with ordinary member events, can be read only
  through `/state_ids` and `/event`.
* A request still parses up to 64 MiB of events under the store's read lock, one after the other.
* Resolving 3 MiB of state or more is over the budget and is admitted only when nothing else holds a part of it. In such
  a room a merge whose state was not recorded is often answered 503 while the server is busy.
* The body is still in memory after the permit is given back, until it is written: at most 64 MiB for each answer.

## Links

* Refines [ADR-0364](0364-a-state-answer-whose-auth-chain-is-over-the-bound-is-refused.md)
* [ADR-0936](0936-an-answer-chooses-its-events-under-the-mutex-and-writes-them-without-it.md)
* Refines [ADR-0284](0284-an-auth-chain-longer-than-the-bound-is-refused.md)
* [ADR-0366](0366-a-send-join-is-refused-before-it-is-stored-when-its-answer-cannot-be-delivered.md)
* [ADR-0909](0909-a-response-may-carry-serialised-json-that-no-signature-accepts.md)
