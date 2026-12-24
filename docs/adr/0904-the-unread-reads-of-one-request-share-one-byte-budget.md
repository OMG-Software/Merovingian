# The unread reads of one request share one byte budget, and an event whose thread is unknown is not counted

* Status: accepted; the budget of `GET /notifications` and its `read: false` for an unknown thread superseded by [ADR-0923](0923-a-page-of-notifications-ends-at-two-mebibytes-of-events-and-never-guesses-read.md) (2026-12-22)
* Date: 2026-12-22

Technical Story: audit findings resource-exhaustion.push-badge.unread-walk-has-no-byte-budget,
resource-exhaustion.sync.read-marker-walk-has-no-byte-budget and
resource-exhaustion.sliding-sync.notification-sort-key-recomputed-per-list

## Context and Problem Statement

Three walks read unread events under `runtime.mutex`: the read markers (`read_markers_for`), the unread count
(`count_unread_by_thread`) and the push badge (`count_push_badge`). Each parses events, and up to three parents of
each event to find its thread. The sender chooses the size of all of them, up to 64 KiB. Only the unread count had a
byte budget (ADR-0655), and that budget was for one room. So three large events and a thousand tiny replies made one
request parse about 190 MB: a push badge held the lock for seconds, up to 36 s, and so did one `GET /sync`. Sliding
sync also counted every room again for each of up to 100 lists.

## Decision Drivers

* The work of one request, or of the pushes of one hold of the lock, is bounded, whatever the size of the events and the
  number of lists, rows and recipients.
* A count is never higher than the true one. A budget may only make it lower (ADR-0207, ADR-0655).
* Counts are exact up to a size that is stated and measured (below), a return after a long absence to a few busy rooms
  included. No room is left without any count because other rooms used up the budget, as long as its events are small.

## Considered Options

* One `EventReadBudget` for each request, charged before each parse, that remembers the relation of every parent it
  read, with a limit that grows with the rooms walked
* The same with one constant for each request
* An in-memory index of event ID to thread root, filled when an event enters the store
* A byte budget for each room only

## Decision Outcome

Chosen option: "one `EventReadBudget` for each request, with a limit that grows with the rooms walked".

* `sync::EventReadBudget` is charged before each parse and each text search of an event. A search costs a sixteenth of
  a parse.
* The budget is an argument of every call of `sync::UnreadEventClassifier`, because each of them also parses events:
  the user's own member events (where the join starts), the visibility and member events in the state of each event,
  the power levels of the room (once for all its events), and an ignored sender's event that may be state. The caller
  asks `refused()` after each call. A refused call has no answer: the walk stops as capped and does not count the
  event. When the start of the join is not known, nothing in the room is counted, because a start that is too low
  gives a count that is too high.
* The search for the start of the join ends at the first join that the user's read marker covers. A user who has read
  the room pays for one small event, however often their profile changed.
* An ignored sender's event is searched for `"state_key"` first and is parsed only when it has one. So the large
  messages of an ignored sender do not use up the budget.
* `HistoryVisibility::can_see` with a budget returns "not visible" when it is refused, and forgets what it learnt of
  that room. The same object decides the timeline, and a refused read must not hide an event there.
* The budget keeps the relation of each parent it read, not the thread. The spec's limit of 3 hops starts at each
  event, so the thread of a parent is not always the thread of its child. A thousand replies to one event now cost one
  parse of it.
* `event_thread_id` with a budget answers "not known" when the budget refuses a parent. Before (ADR-0655), it answered
  `main`. That could count an event that the user had read in its thread. The walk stops there instead.
* `ReadMarkers::incomplete_up_to` says where the walk of the user's own events stopped. An older own event may have
  read messages that the markers do not show as read, so `count_unread_by_thread` goes no further back than that.
* `SlidingSyncRequestLookups` owns the budget of a sliding sync request and counts each room once. The same number is
  the sort key of every list and the count the room is sent with.

A new reader of many events' threads takes the request's `EventReadBudget`. The form of `event_thread_id` without one
is for a request that asks about one or two events.

### The limit of one request

* One room gets at most 512 KiB, its two walks (for its read markers and for its count) together, and 1,000 rows for
  each walk.
* All rooms of a request share a pool of 512 KiB for each room it walks, up to 12 MiB. So up to 24 rooms, no room can
  take anything from another.
* 4 KiB for each room is kept back from the others, for a room whose turn comes when the pool is used up.

The maximum is thus 12.8 MiB for 200 rooms and 15.9 MiB for 1,000 rooms. The rows have a limit of 64,000, and 160 for
each of the first 400 walks and 16 for each later one.

Counts, highlights included, are lower bounds and not exact from these sizes on:

* a room with more than 512 KiB or 1,000 rows of unread events (about 430 events of 1.2 KB);
* a request with more than 12 MiB of unread events in all its rooms (about 10,500 events of 1.2 KB). The rooms walked
  first are exact, and the later ones count what fits in 4 KiB;
* a request that walks more rows than its limit: for example 38 rooms of 1,000 events each that have no unthreaded read
  receipt, whether they are read or not. The later rooms count their newest 160 events. A room with an unthreaded
  receipt costs only the rows after it.

Measured with the production classifier on the development sandbox. All of it is time under `runtime.mutex`:

| Rooms | Unread in each | Event size | Counted | Spent | Time |
|---|---|---|---|---|---|
| 20 | 300 | 1.2 KB | 6,000 of 6,000 | 6.9 MiB | 35 ms |
| 24 | 300 | 1.2 KB | 7,200 of 7,200 | 8.2 MiB | 55 ms |
| 200 | 50 | 1 KB | 10,000 of 10,000 | 10.5 MiB | 75 ms |
| 40 | 300 | 1.2 KB | 10,500 of 12,000 | 12.0 MiB | 111 ms |
| 200 | 1,000 | 0.6 KB | 19,913 of 200,000 | 12.6 MiB | 139 ms |
| 1,000 | 20 | 1.2 KB | 9,205 of 20,000 | 14.1 MiB | 86 ms |
| 1,000 | 10 | 60 KB | 206 of 10,000 | 13.2 MiB | 31 ms |
| 24 | 10 | 60 KB of `[0,0,...]` | 192 of 240 | 11.2 MiB | 146 ms |
| 1,000 | 10 | 60 KB of `[0,0,...]` | 206 of 10,000 | 13.2 MiB | 243 ms |

So the maximum costs about 0.1 s of the lock for ordinary events, and about 0.25 s for events written to be slow to
parse.

An earlier form of this decision gave 1 MiB and 64 KiB for each room. It bounded a request about few rooms more tightly,
but it counted 1,907 of 6,000 events for a user who came back to 20 rooms with 300 unread events of 1.2 KB each, and
found 3 of 20 old mentions.

### The badges of one event

`PushBadgeBudget::reads` holds 2 MiB for all badges of one event. The recipients of one event mostly count the same
events, so the budget keeps the parsed form of the first 1.5 MiB of them until the last badge: each is parsed once and
costs each further recipient a search. When a read is refused, the later recipients get no count, as when the rows are
spent (ADR-0608): a count of 0 would overwrite the badge the client shows. An operation that sends several events in one
hold of the lock uses one `PushBadgeBudget` for all of them.

With 1.3 KB for each event, all 12 recipients with 250 unread events are exact (0.5 MiB) and all 16 with 500 are exact
(1.2 MiB). In a room of 50 local members with 250 unread events, 16 are exact and 34 get no count. That is the limit of
16 badges of ADR-0608, which this decision does not change. All 50 would need 50 badges and 12,600 rows; the bytes
(1.4 MiB) would fit. The members left out change from event to event.

The rule for a request is not used here. Each event sent counts up to 16 badges, so its maximum is 2 MiB, and one
recipient may use all of it. A badge ends at 1,000 (ADR-0207), and 1,000 events of 1.2 KB that notify need 1.2 MiB. So
the byte limit is met only when most unread events do not notify, as in muted rooms: from about 1,700 such events of
1.2 KB on, the badge is a lower bound. Before, the limit was 10,000 rows. The same badge without the byte limit took
43 ms in place of 11 ms, for 7 MiB in 20 rooms, for each recipient.

### An email digest

The count for an email uses the rule for a request, with at least 2 MiB: 512 KiB for each joined room, up to 12 MiB. A
pusher is sent at most one email per throttle (one hour by default), so the cost does not follow the number of events.
`EmailPush` drops a digest only when the count is 0 and is exact. A capped count is a lower bound: the email says "at
least N", or gives no number when N is 0. Before, about 35 large events that notify nobody hid an unread message. The
price is an email that may be unnecessary: when the user has read the message, but the budget ends before the walk gets
to it. ADR-0943 keeps that to a walk that ends above the first notification of the email.

### Positive Consequences

* Counts are exact for a long chain of replies to large events, where the budget of ADR-0655 ran out after two
  replies.
* A capped badge knows the start of the join, so it counts more than before and still not too much.

### Negative Consequences

* Past the sizes above, counts are lower than the true ones, highlights included, and a later room can show 0: 4 KiB
  hold no event of 60 KB. In the measurement of 1,000 rooms with 60 KB events, 974 rooms showed 0. A sender who shares
  24 rooms with a user can use up the pool. The events of the rooms are still sent. Reading the rooms, or a sync that
  sends fewer of them, corrects the counts.
* A user who re-sent large member events of their own in one room sees no unread count there until they read the room.
* `GET /notifications` can answer `read: false` for an event whose thread the budget did not reach. ADR-0617 accepts
  this for very old events.
* The budget bounds one request, not one user. A user who sends many requests pays for each. The rate limits are the
  bound for that.
* The kept events of one badge budget use up to about 30 MiB of memory for dense JSON (measured: 20 MiB for 1 MiB of
  `[0,0,...]`), freed with the budget.

## Pros and Cons of the Options

### An index of event ID to thread root

* Good, because the read-marker walk would parse nothing.
* Bad, because the unread count and the badge must still parse each event for the push rules, so they need the byte
  budget as well.
* Bad, because every writer of an event (live, federation, backfill, a parent that arrives after its child, redaction,
  the start-up load, worker snapshots) must keep it right, and a wrong thread gives a wrong count for good.
* Bad, because the start-up load would parse every stored event that has a relation.

### One constant for each request

* Good, because it is simpler than a pool that grows with the rooms.
* Bad, because a request about few rooms could then spend the same as one about many, or, with a limit for each room,
  the last rooms would get nothing when earlier rooms used it up.

### A byte budget for each room only

* Bad, because a user can be joined to 1,000 rooms: 512 KiB for each is about 500 MB for one request.

## Links

* Refines [ADR-0655](0655-an-unread-count-parses-a-bounded-number-of-bytes-and-an-idle-room-is-not-counted.md),
  [ADR-0617](0617-unread-counts-and-read-markers-read-a-bounded-number-of-the-newest-rows.md),
  [ADR-0608](0608-the-badges-of-one-event-share-one-row-and-call-budget.md),
  [ADR-0722](0722-the-badges-of-one-event-share-one-glob-step-budget.md) and
  [ADR-0665](0665-a-sliding-sync-request-learns-the-callers-rooms-once-and-every-list-reads-that.md)
* Refined by [ADR-0943](0943-an-event-read-in-the-main-timeline-costs-no-parse-and-an-email-is-about-what-came-since.md)
  (2026-12-24): an event read in the main timeline costs a search, and an email is not sent when nothing since its first
  notification is unread
