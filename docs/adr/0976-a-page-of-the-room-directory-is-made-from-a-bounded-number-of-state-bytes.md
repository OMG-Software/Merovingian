# A page of the room directory is made from a bounded number of state bytes

* Status: accepted; amends [ADR-0724](0724-a-filtered-directory-request-parses-a-bounded-number-of-bytes.md) (its assumption that the size of a page bounds the work for it); amended by [ADR-0981](0981-the-room-directory-keeps-what-it-read-of-each-room-and-counts-the-values-it-parses.md) (the values are counted too, and what was read is kept)
* Deciders: James Chapman
* Date: 2026-12-25

Technical Story: security audit run-1 (2026-12-22), a request without an account that parses 50 MB under the runtime lock

## Context and Problem Statement

The entry of a room in the public directory is made from eight state events. Each is parsed whole, with the runtime lock
held, for one short string. ADR-0724 limits what a filter or search may parse, and left the page itself to the limit of
its size. A user can pad the events to 64 KiB each; the padding is parsed and never reaches the page. A request without
an account then parsed 500 KB for each listed room. How is a page limited?

## Considered Options

1. A smaller maximum for `limit`. A page of 100 padded rooms still parses 50 MB.
2. A summary for each room, stored when its state changes. It removes the parse, and needs a table, a migration and a
   writer on every path that changes state.
3. A budget of bytes for the state that a page is made from.

## Decision Outcome

Chosen option: 3. Before a room is read, the sizes of its eight events are added up from the index, and charged to a
budget of 4 MiB (`max_public_rooms_page_state_bytes`). The page ends before the first room that does not fit, with a
`next_batch` that starts there. The first room of a page is always served, or paging would stop at it. The same function
answers the client and the federation routes. The specification lets a server send fewer rooms than `limit`.

The budget is apart from the one for filters and searches, so a search finds what it found before. A request parses at
most 8 MiB and one room.

The space hierarchy makes a similar summary. It has had a budget since
[ADR-0902](0902-a-hierarchy-request-parses-1-mib-and-its-token-names-a-place-in-the-tree.md).

### Positive Consequences

* The time under the lock for one request does not depend on what users put into state events.

### Negative Consequences

* A directory of about 1,000 rooms with ordinary events may now need two pages where one was enough.
* Padded rooms at the start of the directory make its first pages short: eight rooms each at the worst.
