# Relations and threads choose a page from the relation index and end it at a budget of bytes

* Status: accepted; refines [ADR-0430](0430-bundled-aggregations-are-built-from-a-relation-index-in-the-event-table.md) (what its index lists), [ADR-0345](0345-hierarchy-and-threads-reads-are-bounded-by-the-page-and-a-visit-budget.md) and [ADR-0475](0475-relations-recursion-is-three-levels-and-two-thousand-events.md) (their limits of rows)
* Deciders: James Chapman
* Date: 2026-12-25

Technical Story: review of the fix for security audit run-1, room reads that [ADR-0977](0977-a-page-of-a-rooms-events-is-chosen-within-a-budget-of-bytes.md) left out

## Context and Problem Statement

`GET /relations` parsed every event of the room that names a relation, and `GET /threads` parsed up to 10,000 of its
newest events, both with `runtime.mutex` held. The senders choose how large those events are, so one request could parse
hundreds of megabytes. How do both get the limit that ADR-0977 gave `/messages`?

## Considered Options

1. The table remembers, for each row, which event it relates to and how. Both requests choose their events by that, and
   a page ends after 2 MiB of the events it returns.
2. The budget of ADR-0977 over the walks as they are. `/relations` would return empty pages in a room with large events,
   although the few children of the event asked for are known.
3. The relation stored in columns. It needs a migration that parses every stored event.

## Decision Outcome

Chosen option: 1.

* `EventTable` derives a `RowRelation` from the JSON of a row when the row is added or changed: the target, the kind, and
  a tag of the `rel_type` and of the event type. It is kept as the index of ADR-0430 is, so no writer can forget it.
  Relations of any other type, `m.annotation` included, are listed under the kind `other`. The bundled aggregations never
  read that kind, and an event with no other relations is not looked at for them (`has_aggregated_children`).
* A tag is a BLAKE2b digest of 128 bits. Senders choose these texts, and one who finds two with the same tag could fill
  pages with events that were not asked for, and lead a recursive walk through them. A short `std::hash` allowed that.
  When libsodium fails there is no tag, and `relation_tag_matches` lets an absent tag match nothing, not even another
  absent one. A request with a filter then finds no events, where a common value for the failure would let the walk
  through all of them. `fetch_relations` still compares the real `rel_type` and type in the event it is about to
  return, which it parses for the answer anyway.
* `sync::read_relations_page` takes the events from the index. The page ends at its `limit`, after
  `max_messages_events_examined` rows, or after 2 MiB of the events it returns (`room_page_event_bytes`).
* The rows of each target and kind are kept in stream order. A `RelationCursor` finds the start of a page by binary
  search and gives one row at a time, so a page costs the rows it looks at, however many relate to the event. A list of
  all of them, made for each page, let one popular event hold `runtime.mutex` for longer with each relation. Rows that
  are not asked for count too, since anybody can relate events to this one: a page may be empty and have a `next_batch`.
* With `recurse`, the walk goes on from the oldest `max_messages_events_examined` direct relations, and looks at as many
  rows below them, besides the limit of ADR-0475. The direct relations are all listed. When there are more of them,
  `recursion_depth` is 1.
* `/threads` finds the threads without a parse. The visibility check of the children has 2 MiB, and the roots and latest
  replies that a page returns have 2 MiB.
* These budgets are separate, so that one cannot use up another and leave a page empty. To choose a page and return its
  events, `/threads` therefore parses at most 4 MiB of event JSON. `/relations` parses at most 6 MiB: 2 MiB for the
  page, 2 MiB to find `prev_batch` when the request has a `from`, and 2 MiB for the visibility checks of `recurse`. That
  is not a limit for the whole request. The bundled aggregations of the returned events are outside these budgets, as in
  ADR-0977: they have limits of number only, such as 64 edits for each event (ADR-0430).
* `next_batch` names the first event or thread that was not dealt with. The first one of a page is always dealt with, so
  paging reaches the end, and nothing is lost or given twice. That does not break the budget: an event has at most
  65,536 bytes, and one that a whole budget could not pay for would be passed over, not returned.
* Rows with an equal stream ordering come in the order they were added, as in the rest of the table, whatever their
  kinds. A token is a stream ordering and cannot name a place between two such rows: paging relies on the server giving
  each event an ordering of its own (`allocate_stream_ordering`).

### Positive Consequences

* What a request parses to choose a page does not grow with the room or with the size of its events.
* A `/relations` request no longer walks the room.

### Negative Consequences

* A page of large events is shorter than `limit`. The specification allows it.
* Each event with a relation takes some 150 bytes more in memory.
* When finding out what the caller may see costs more than 2 MiB, `/threads` leaves out the threads whose replies come
  after that, as it leaves out those older than the newest 10,000 events.

## Links

* Tests: `tests/unit/test_relations_page.cpp`, `tests/unit/test_event_table.cpp`,
  `tests/integration/test_room_scan_byte_budget_flow.cpp`
