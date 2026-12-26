# A page of a room's events is chosen within a budget of bytes

* Status: accepted; refines [ADR-0616](0616-a-sync-timeline-is-read-from-the-newest-row-and-stops.md) and [ADR-0656](0656-context-and-initialsync-examine-a-bounded-number-of-rows-and-walk-the-room-in-place.md) (their limits of rows)
* Deciders: James Chapman
* Date: 2026-12-25

Technical Story: security audit run-1 (2026-12-22), one request for a room's messages holds the runtime lock for seconds

## Context and Problem Statement

`GET /messages`, `/context`, `/initialSync` and the timelines of both syncs look for the events of a page with
`runtime.mutex` held. They limited the rows they look at, to 1,000 or 10,000. The sender chooses how large an event is,
up to 64 KiB, and a filter on types or `contains_url` parses each event it looks at. 10,000 events can hold 640 MB. The
ignore list and the history visibility check parse events as well. ADR-0904 and ADR-0922 gave the unread counts and
`POST /search` a budget of bytes. How are the other walks limited?

## Considered Options

1. The `sync::EventReadBudget` of ADR-0904 for each of these walks, with the page's token as the way to go on.
2. The event type stored in the row, so that a filter on types needs no parse. It needs a migration that parses every
   stored event, or a parse of all of them at each start, and `contains_url` and the visibility check still parse.
3. A lower limit of rows. Ordinary rooms would get short pages, and large events would still cost 60 times more.

## Decision Outcome

Chosen option: 1.

* `TimelineEventSelector` is the one place that decides whether an event of a timeline is for a user: the filter, the
  ignore list, the history visibility. It charges each parse before it is made. It parses nothing when the sender alone
  decides, and nothing when the filter names no type and no `contains_url`. An ignored sender's event is searched for
  `"state_key"` first, as in ADR-0904.
* `RoomPageWalk` fills a page of `/messages`, `/context` or `/initialSync`. It ends after the rows of
  `max_messages_events_examined` or after 2 MiB (`room_page_event_bytes`). That is what a page of notifications has
  (ADR-0923), about 40 ms. The two sides of `/context` are two walks. The events a walk returns are charged again,
  to the same 2 MiB, because the answer parses them: that is the limit for choosing and returning together. The token
  then names the last row dealt with. Rejected rows after a full page are stepped over within the same limit of rows.
* The first row of a walk is always dealt with. One that a whole budget cannot pay for is passed over and not shown,
  as in a search. So every page gets further, and paging reaches the oldest event.
* The timelines of one `/sync`, and of one sliding sync request, share one budget by the rule of ADR-0904: 512 KiB for
  each room, 12 MiB for the request, and 4 KiB kept back for each room. It is apart from the budget of the counts. When
  it refuses a read, the window ends before that row, is `limited`, and `prev_batch` leads to the row. An incremental
  sync shows such a room even when its window is empty: otherwise the client would never hear of what is there, because
  the next sync starts after it. The events a
  timeline returns are not charged: the limits of rooms and of events bound them, and shorter timelines would harm every
  first sync.
* Whether a user may see an event from before their join depends on their deepest join. `HistoryVisibility` now reads
  their member events deepest first and stops at the first join. Before, it parsed all of them, so a user with many
  would have spent the budget there and lost sight of the older history.
* `/messages` reads the room's rows in place from the place its token names, as ADR-0656 has it for `/context`. It made a
  list of the whole room for each page, and parsed every event of an ignored sender to do so.

### Positive Consequences

* What one request parses to choose events does not depend on the size of the events or the length of the room.

### Negative Consequences

* A page of large events is shorter than `limit`: about 34 events of 60 KB. The specification allows a shorter page,
  and `end` says that there is more.
* A filter that few events pass gives more pages, some of them empty, once about 2,000 events of 1 KB were looked at.
* When only events of ignored users are left, `/messages` still gives an `end`, and the page after it is empty.
* The budget is for one request. The rate limits bound the requests.
* `/relations` and `/threads` choose their pages from an index and have a budget too
  ([ADR-0990](0990-relations-and-threads-choose-a-page-from-the-relation-index-and-end-it-at-a-budget-of-bytes.md)).
* The bundled aggregations of the returned events are outside this budget, as in ADR-0922.
* A user with no recorded state for old events (stored before ADR-0064) and more than 2 MiB of member events of their
  own in one room does not see those old events.

## Links

* Uses the budget of [ADR-0904](0904-the-unread-reads-of-one-request-share-one-byte-budget.md)
* Follows [ADR-0922](0922-the-context-walks-of-one-search-share-one-budget-and-an-event-filter-holds-at-most-16-inner-wildcard-patterns.md)
