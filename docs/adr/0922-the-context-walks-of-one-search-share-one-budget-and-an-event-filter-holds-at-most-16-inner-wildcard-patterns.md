# The context walks of one search share one budget, and an event filter holds at most 16 inner-wildcard patterns

* Status: accepted
* Date: 2026-12-22

Technical Story: security audit run-1, the findings on `POST /search` context walks and wildcard patterns (M-18, M-26)

## Context and Problem Statement

With `event_context`, a search walks the room away from each match until enough events pass the filter. The walk had no
limit when nothing passed, and it started again for each result, so a small request parsed the same room up to 200
times under `runtime.mutex`. [ADR-0332](0332-search-filter-lists-are-prepared-once-per-request.md) made long filter
lists free of cost per event, but a pattern with a `*` before its last character (`*a*`) is still tried against every
event, and a search could hold as many as its body has room for. The scan for matches had a limit of rows and none of
bytes. How is the work of one search bounded?

## Considered Options

* One budget of rows and bytes for all context walks of a request, a memory of what was decided about each event, a
  byte budget for the scan, a limit on inner-wildcard patterns, and a bounded form of each pattern
* A limit of rows for each walk
* The limit of 100 entries for each list, as `/messages`, `/context` and `/sync` have it (ADR-0657)

## Decision Outcome

Chosen option: the first.

* `SearchContextReader` does the walks of one request. It charges a `sync::EventReadBudget` of 40,000 rows
  (`search_context_rows`) and 4 MiB (`search_context_bytes`): each row it looks at, each parse, the bytes of the type
  for each inner-wildcard pattern, the reads of `HistoryVisibility::can_see`, and each event again for each match
  whose context returns it, because the answer holds it each time.
* It judges an event once for a request. A later walk over the same event costs a row and a look-up.
* The first refusal ends all later walks too. Otherwise the content of an answer would depend on which later events
  happen to be small.
* When a walk is cut, `start` or `end` is the position of the last event it dealt with, so a client goes on from there
  with `/messages` and misses nothing. A match after the cut has an empty context whose tokens are its own position.
* The scan for matches reads at most 16 MiB (`kSearchScanBytes`) besides its limit of rows. An event it cannot read is
  left to the next page, and `next_batch` names the last one it did read. It always reads the first event of a page,
  so paging ends.
* Every pattern of a client's filter passes through `sync::normalised_type_pattern` where the filter is parsed, for
  `/search`, `/sync`, stored filters, `/messages` and `/context` alike. A run of stars becomes one star. A pattern with
  more than 255 other characters can match no event type and becomes the empty pattern. It stays in its list, so a
  `types` list of such patterns alone still matches nothing. The matcher steps over each character of a pattern, and a
  limit on their number did not bound that: 100 patterns with 10,400 stars each took 4.2 s for one search.
* What is left for a client to choose is how the 255 characters are spread over runs. One match then takes 14 ns for an
  ordinary pattern and at most about 2 µs, against a type of 255 bytes made for it (measured).
* An event filter with more than 16 inner-wildcard patterns (`sync::max_inner_wildcard_patterns`), `types` and
  `not_types` together, is refused with 400 `M_INVALID_PARAM`, by every endpoint that takes a filter and when a stored
  filter is used. A hostile room can hold any number of state events, and `/sync` tries the patterns against each of
  them, so the limit of ADR-0657 for a list, 100, is too high for these: 200 of them cost 0.4 ms for each event. Exact
  entries and prefixes (`m.room.*`) are not counted: in a search they cost nothing for each event, as ADR-0332 decided,
  and elsewhere a comparison.
* We know of no client that sends more than one or two such patterns. That is what we know, not the result of a survey.

A limit for each walk still allows it 200 times in a request. The limit for each list would refuse the long exact lists
that ADR-0332 accepts on purpose. To refuse a pattern that is too long would break a stored filter that works today; it
can match nothing, so nothing is lost by treating it so.

### Positive Consequences

* The work of a search does not depend on the size of the events, on how many the filter removes, or on the results.

### Negative Consequences

* A stored filter with more than 16 such patterns worked before and is now answered with 400 when it is used. Its client
  must upload another one.
* In a room of large events, or with a filter that lets few events through, the later results of a page have less
  context than was asked for, or none.
* A page of results can be short, or empty, and still have a `next_batch`. The specification allows this.
* The budget is for one request. The rate limits bound the requests.
* The bundled aggregations and the `include_state` of the results are outside these budgets.

## Links

* Refines [ADR-0332](0332-search-filter-lists-are-prepared-once-per-request.md),
  [ADR-0333](0333-search-result-context-is-built-only-when-requested-from-one-pass.md) and
  [ADR-0657](0657-every-list-of-a-sync-filter-holds-at-most-one-hundred-entries.md)
* Uses the budget of [ADR-0904](0904-the-unread-reads-of-one-request-share-one-byte-budget.md)
