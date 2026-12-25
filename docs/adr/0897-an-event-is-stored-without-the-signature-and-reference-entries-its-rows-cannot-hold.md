# An event is stored without the signature and reference entries its rows cannot hold

* Status: accepted
* Deciders: James Chapman
* Date: 2026-12-22

Technical Story: security audit run-1, `data-lifecycle.event-graph-rows.unverified-signature-names-block-storage`

## Context and Problem Statement

An event's `prev_events`, `auth_events` and `signatures` are also written as rows of `event_edges`, `event_auth` and
`event_signatures`, in the transaction that stores the event. The author of the event writes these lists. Of the
signatures only the sending server's is verified; the spec lets an event carry others, and says nothing about their
names. A name with a NUL byte, a name longer than a PostgreSQL index row may be, or a reference named twice made the
backend refuse its row, and with it the event. One such event in a `send_join` answer refused the whole join, and one in
a transaction left this server without an event every other server has. What should the store do with such an entry?

## Decision Drivers

* A valid event must be stored: other servers have it, and what follows it needs it.
* SQLite and PostgreSQL must decide the same, and the rows, the store in memory and a store loaded again must agree.

## Considered Options

* Leave the entry out of the rows, and store the event
* Refuse the event when it is parsed
* Keep the row, and escape or hash what the backend cannot hold

## Decision Outcome

Chosen option: "Leave the entry out of the rows". `keep_storable_event_relations` in `PersistentStore.cpp` runs in both
writers (`store_event`, `prepare_store_event_with_state`) before a statement is built, and changes the event itself, so
the statements, the rows in memory and the event in memory come from one list.

* A signature entry is kept when its server name, key ID and signature are each 1 to 255 bytes of printable ASCII
  without a space, and it is the first for its server and key.
* A referenced event ID is kept when it is 1 to 255 bytes of UTF-8 without a NUL, and it is the first of its list.
* `events.json` keeps every entry: it is what is hashed, signed and sent to other servers. The rows are an index of it.
* A new writer of these rows calls the function first. The store never refuses an event for these entries.

### Positive Consequences

* No text in an unverified entry can keep an event, or a join, out of the database.
* Every real entry has its row: the kept form covers every server name, key ID and base64 signature of the spec.

### Negative Consequences

* `PersistentEvent::signatures`, `prev_event_ids` and `auth_event_ids` of a stored event can be shorter than the lists in
  its JSON. Code that judges a received event must use the parsed event, not the stored one.

## Pros and Cons of the Options

### Refuse the event when it is parsed

* Good, because nothing unusual reaches the store.
* Bad, because the event is valid. The room would split between this server and the others.

### Escape or hash what the backend cannot hold

* Good, because no entry is lost from the rows.
* Bad, because the rows would hold names nothing can look up, for signatures nobody verified.
