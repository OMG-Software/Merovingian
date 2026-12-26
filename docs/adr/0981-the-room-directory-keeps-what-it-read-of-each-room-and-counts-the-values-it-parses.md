# The room directory keeps what it read of each room, and counts the values it parses

* Status: accepted; amends [ADR-0902](0902-a-hierarchy-request-parses-1-mib-and-its-token-names-a-place-in-the-tree.md) (a hierarchy request also counts values), [ADR-0976](0976-a-page-of-the-room-directory-is-made-from-a-bounded-number-of-state-bytes.md) and [ADR-0724](0724-a-filtered-directory-request-parses-a-bounded-number-of-bytes.md) (bytes alone do not bound a parse), and [ADR-0460](0460-one-listing-and-one-strict-reader-serve-the-published-room-directory.md) (a page is at most 1 MiB)
* Deciders: James Chapman
* Date: 2026-12-25

Technical Story: review of the fix for security audit run-1, repeated directory requests that hold the runtime lock

## Context and Problem Statement

ADR-0976 lets a request for the room directory parse 4 MiB of state, or 8 MiB with a filter. The time to parse goes by
the number of JSON values and not by the bytes. For 100 rooms whose events are padded to 62 KB with small members, a
request took 30 to 47 ms with the runtime lock held, and 50 to 70 ms with a search; for one long string it takes 1.4 ms.
Nothing was kept, so the next request took as long. Three addresses without an account, or one server, could hold the
lock most of the time. How does a repeated request become cheap?

## Decision Drivers

* A directory that did not change costs no parse, for clients and servers, with and without a filter.
* A change of state and a redaction are visible in the next answer.
* No new writer on the paths that change state, and no migration.

## Considered Options

1. Keep the eight texts of each room in memory, for as long as the room has the same state events.
2. The same in a table that is written when state changes. ADR-0976 did not choose it: it needs a migration, and a path
   that forgets to write it shows a redacted name.
3. Only a lower byte budget. A budget that is safe for small members leaves a few rooms on a page of ordinary ones.
4. Keep whole answers. Every `since`, `limit` and search term is another answer, and an attacker chooses them.

## Decision Outcome

Chosen option: 1, `PublicRoomSummaryCache`. It has a mutex of its own, a leaf, because the threads of a federation
worker that answer a hierarchy read the worker's store at the same time.

* **What makes a text invalid.** `database::room_state_revision` (ADR-0624, ADR-0697) moves with every change of a
  current state row, with an event that becomes rejected, and with `replace_event_json`, which a redaction uses. When it
  moved, each text is compared with the current event: the same event ID and the same BLAKE2b digest of its JSON keep
  the text. The size of the JSON is not enough: an event held redacted can be replaced by its whole copy, with
  signatures that a sender chose. A join in a busy room therefore costs no parse, only
  the digests of at most nine events, once.
* **What is kept.** A text of at most 256 bytes. Of a longer one only its place in the event, and it is copied from there
  for each answer. No text is cut, so a room looks and is found as before.
* **Bounds.** 65,536 rooms and 64 MiB. The rooms unused for the longest time go first.
* **The budget.** A request may parse 131,072 values for a filter or search, and as many for the entries of its page,
  beside the byte budgets, which stay. The number of values is estimated from the number of `,`, `:`, `[` and `{`
  before the parse. A text that is kept costs its length and 32 bytes.
* **Progress.** The first parse of a request is always allowed. The rooms that a request parsed cost the next one no
  values, so repeated requests get through the directory. Without this, one room with more values than the budget would
  hide every room after it from a search.
* **The page.** At most 1 MiB instead of 8 MiB. When nothing is parsed, copying and writing the texts is the work.
* **Room summaries and space hierarchies.** They need no account, or are open to any server, and read the same events. They
  use the kept texts, and beside them the room version, the encryption and the rooms that a join rule allows. An event
  that several of these come from is parsed and charged once. The budget of a hierarchy request (ADR-0902) counts values
  as well: 131,072 beside its 1 MiB, for the state and the links that it parses. The answer of another server counts its
  bytes only, because it is parsed without the runtime lock and within the memory for large documents (ADR-0910). It may
  have 262,144 values, one for each 8 of the 2 MiB it may be long, or it is not used. The smallest room or link takes
  some 11 bytes for each value. With one value in 2 bytes, 2 MiB took 32 ms to parse, and ordinary rooms take 14 ms.
* **The rate.** `/_matrix/client/v3/publicRooms` has a built-in limit of 120 requests per minute for each address,
  instead of the 600 of the generic tier, for what the bounds above leave. An operator's own setting still wins.

Measured with `-O2`, in milliseconds under the lock:

| Directory | Before | First requests, at most | Then |
|---|---|---|---|
| 100 rooms, events of small members, list | 47 | 7 | 0.1 |
| the same, search and type | 71 | 9 | 0.1 |
| 100 rooms, names and topics of 62 KB, list | 7.5 | 5 | 2 |
| the same, search without a match | 4 | 12 | 4 |
| 1,000 ordinary rooms, list | 12 | 8 | 1.4 |

### Positive Consequences

* Whoever wants the server to parse again has to change the state of a published room for each event parsed, which
  costs them a request with an account and the server much more than the parse.

### Negative Consequences

* After a start, the first answers for a large directory have fewer rooms: about 360 ordinary rooms for each request,
  with a `next_batch`. A search finds only what it examined, as since ADR-0724, until the directory was read once.
* The links of a space (`m.space.child`) are not kept, because there can be any number of them. A hierarchy parses them for
  each request, within its budget.
* Hierarchies and summaries of rooms that are not published take places in the cache too.
* Somebody with more than about 50,000 published rooms can push the others out. A request then costs what a first
  request costs.
* A search still reads up to 4 MiB of long texts for each request, about 4 ms. Clients are held to 120 a minute. Another
  server has only `security.federation.per_origin_request_rate`, 3,000 a minute, so with 22 or more rooms of such texts
  published here it can use up to a third of the lock. A lower limit for this one endpoint would need a new setting.
