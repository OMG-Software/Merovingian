# An answer chooses its events under the mutex and writes them without it

* Status: accepted
* Deciders: James Chapman
* Date: 2026-12-22

Technical Story: security audit run-1, M-08 (a read of a room's state has no limit in bytes)

## Context and Problem Statement

`GET /state`, `/members`, `/sync`, sliding sync, `/context`, `/messages`, `/search` and `/initialSync` answer with a
room's events. Their number was limited in places, their bytes nowhere. Each reader parsed every event and kept all the
trees until the answer was written, up to three copies of them, with `runtime.mutex` held. A tree takes 23 to 64 times
the memory of its text (ADR-0909), and an event may have 64 KiB. One user with a room of padded state could so stop the
server for all others, or exhaust its memory, with one request.

An honest room of 50,000 members has 36 MB of state, more than the attack needs, and the specification gives `/state`,
`/members` and `/sync` no way to answer with a part of it. How is the cost bounded without a limit that honest rooms
meet?

## Considered Options

1. Choose the events under the mutex, ask for memory, and write the answer one event at a time without the mutex.
2. A limit in bytes for the state that one answer may carry.
3. Leave the rooms that do not fit to the next `/sync`.
4. Copy the text of all events under the mutex.
5. A limit in bytes for the state that a room or a user may store.

## Decision Outcome

Chosen option: 1.

* **Choose.** Under `runtime.mutex` a reader collects references to state events (`StateEventRefs`): the event's
  position in the event table and its `replaces_state`. Type, state key and sender are tested on the rows. A reader that
  needs a few events never parses the others.
* **The state before an event is read, not resolved.** See below.
* **Ask.** An answer asks once, for all the stored events it carries, the to-device messages of a sync among them, with
  `acquire_answer_memory`, the budget of ADR-0932: twice the text and 384 bytes for each event. It asks before it
  changes anything (a delivered to-device message, a lazily loaded member, the position of a sliding sync connection). A
  refusal is 429 `M_LIMIT_EXCEEDED` with `Retry-After`, and the same request can be sent again. An answer that costs 2
  MiB or less needs no permit, and any answer is admitted when no other of its size holds one, so no room is too large
  to read.
* **Write.** `append_state_events` runs without the mutex. It takes the lock for each batch of at most 256 KiB or 512
  events, copies their text, lets it go, and then parses, writes and frees one event after the other.
* The answer holds the state of one moment, that of the choice, which is also that of `next_batch`. An event redacted
  before its batch is copied comes in its redacted form.
* **Rows of the event table are never removed while an answer can name them.** A position is only good for that long.
  The main process removes none. `EventTable::removals()` counts them all the same, and an answer whose count differs is
  a 500 and not another event.
* A sync writes each to-device message as text before it reads the next one, so a full queue is one tree and its text.
  Receipts and typing of a sliding sync are text and are counted. What a sync says of presence, device lists and
  receipts beside that is made of rows this server writes, and is not counted.
* An event that cannot be read or written is left out and counted in the log, as ADR-0913 has it for `/sync`. Before,
  `/state` answered 500 for the whole room, and others sent `{}`.
* The events of timelines and pages (`/messages`, `/context`, `/search`, sticky events) need the viewer's own `unsigned`
  members from the store. Each is still made under the mutex, but it becomes text at once, so there is one tree, and its
  text is part of what the answer asks for.
* `required_state` of sliding sync gains `replaces_state`, and the `room_id` that the create event of a version 12 room
  lacked while every other event had it. It no longer has the viewer's `membership`, `prev_content` and
  `transaction_id`, like `state` in `/sync`. This refines ADR-0402. The specification says that servers MAY omit
  `membership`. It does not say so of the other two, but marks neither as required, and `unsigned` as optional. Without
  `prev_content` a client must assume that a member's previous membership was `leave`. That matters for showing a change
  in a timeline, which keeps the field, and not for the state itself. To keep it would cost a second stored event for
  each one, which must be found, judged for its visibility and parsed.

### The state before an event with several `prev_events`

A sync whose timeline begins with such an event resolved the states after them. That parses every event of all of them
and keeps the trees, under the mutex and before the answer asks for memory: five trees of each event for two states. The
group remembered when the event came (ADR-0694) did not help, because a read has other limits (ADR-0365).

`recorded_state_before` takes the state from the groups recorded for the event. It parses nothing:

* An event whose own group rests on a state that one server listed (`sa:`, ADR-0917) is looked at first. It may have
  been placed on that list, or on the state held here in its place (ADR-0918), and neither is the state after its
  `prev_events`. So the state before is told only when the group is, or hangs from, the event's own `sa:sb:<event>`,
  which is the stored result of resolving them. Messages and rejected events are no exception.
* Any other event that sets no key in its own group (a message, a rejected or a soft-failed event) has that group as the
  state before.
* Otherwise the own group holds every key but one with its value before. The value that the event replaced is found
  - in the states after the `prev_events`, when they all hold the same event for the key. "Update the result by
    replacing any event with the event with the same key from the unconflicted state map" (rooms/v10.md and v12.md,
    "Algorithm"), so a resolution keeps it. With one distinct state, that state is the answer, also for a key that it
    does not hold.
  - or in the stored result of their resolution (`sb:<event>`), when the own group hangs from it.
* In every other case the function says that it does not know.

These cases look as if they could be told, and cannot:

* **No state holds the key.** A resolution also applies events of the auth difference, and can bring in one that no
  state held, such as an old membership.
* **The parent of the own group is some `sb:` group.** An event of this server hangs from the state after its first
  `prev_event`, and that can be the `sb:` group of an older event. So a parent that is also the state after a
  `prev_event` does not count.
* **The group is marked, and all `prev_events` agree on the key.** The key would then have its true value and every
  other key the listed or the held one: new power levels with an old topic. That is no state the room ever had.
* The own group is a snapshot without a parent (each 100 deltas), or was recorded before ADR-0694, or a second time.

When it is not known, a client's sync does not resolve either. It gives the event's own group without the event, with
the event it replaced when its `auth_events` name that. So the old value of a key can be missing from `state` when the
timeline begins with the event that replaced it: the new value is in that timeline. Federation must give the exact
state, and resolves with leave from its budget (ADR-0935).

That group may not stand in as it is when it is marked. A server that lists an old state would so set back what clients
hold, while the room itself keeps the newer value. The same goes for an event whose only `prev_event` has a marked
group, since the mark never ends (ADR-0917) and such rooms have many of them. For these the room's own state corrects
the group, or the state before that was recorded. It is taken at the end of the answer: at its position, or for a user
who left at the leave. For each key of the room's state there:

* Its event is in the timeline that is sent: the client gets the recorded value, if that event lies before the timeline,
  else none. An event that was fetched before it was delivered keeps its early place (ADR-0919), so its group can name
  events that follow it in the timeline.
* In every other case the client gets that event, also when the group lacks the key. It may have come after the start of
  the timeline: a user need not see each event there (ADR-0415), and a filter can leave it out.

A key that the room's state does not have is left out. What the client holds after the timeline is then the room's
state, and `state` has no event from after the answer's position or a leave. The exception is a key that an event in the
timeline sets although the room settled on another: a client applies the timeline last. Nothing is resolved, and nothing
more is parsed.

To take the current state for a user who left is wrong: the room may have gone back to an older event since, which lies
before the timeline too. To look in `auth_events` for the values that changed is not enough: they never name a topic. To
ask only whether the room's event lies before the timeline is not enough either: one that came later, and that the user
cannot see, was then in neither part.

An answer without a timeline (a filter, or a rejoin) has the state at its position. While an earlier event is still
being stored (ADR-0247), the current state is ahead of that, and the first event above the position can be such a merge.
So the state is taken from the log of changes (`resolved_state_entries_at_position`, ADR-0827). A user who left gets the
state at the leave when no group tells the one before the timeline, as in rows from before ADR-0064.

The log does not reach the position at which the process started, one from before 1,024 later changes of the room or
65,536 in all, or one from before the room was read again from the database. Only then the events are asked
(`state_entries_at_position`), and a key that such a merge changed can be missing from `state` and `state_after`. It
takes an event that is still being stored, for example the first one since the start, and the merge comes with the next
sync.

Known limits, in a room with a listed state:

* An event from before the list has a group without the mark, also one that arrives late, on an old branch. A timeline
  that begins with it has the state of that time. A later change that the user cannot see is then in neither part, as in
  a room without a list.
* When a resolution returns a key to an older event, no new event says so. A sync that is not `limited` does not
  either.

Option 2 closes honest rooms for ever. Option 3 loses state: `next_batch` moves on, and a room that was left out comes
back with its next event only, and without its state (ADR-0658). Option 4 holds the mutex for as long as 36 MB take to
copy and needs one copy more.

Option 5, a write limit, is not needed once a read costs what the text costs, and it does harm. Honest rooms hold more
than the attack needs. State from other servers cannot be refused without splitting the room. A total for the room can
be filled by anyone who may write state, and then its moderators can set nothing; exempting bans, kicks and invites
opens it again, since their content is free. That one account can make the store grow is another question, and not only
one of state: messages stay in memory just the same. It would need a quota over all events of a user.

### Measured

The real server before and after, with 200 events of 60 KB in one room (12 to 18 MB of answer). Memory is the growth of
the resident size to its peak. The wait is the longest `GET /account/whoami` of another user meanwhile. One run each, on
a host that did other work, so the times are rough.

| Request | Memory before | after | Wait before | after |
|---|---|---|---|---|
| first `/sync` | 691 MiB | 41 MiB | 1.72 s | 0.49 s |
| `GET /state` | 258 MiB | 26 MiB | 0.45 s | 0.01 s |
| `/messages?limit=500` | 258 MiB | 31 MiB | 0.81 s | 0.64 s |
| sliding sync, whole state | 266 MiB | 28 MiB | 0.89 s | 0.05 s |
| sliding sync, 200 messages | 261 MiB | 39 MiB | 1.25 s | 0.63 s |
| `/context` with state | 476 MiB | 27 MiB | 1.47 s | under 0.01 s |

A room with 200 state events of 55 KB in which one event merges two branches, in the test binary. The JSON is an array
of small numbers, which has about the largest trees.

| Request | Events parsed before | after | Memory before | after | Time before | after |
|---|---|---|---|---|---|---|
| `/sync`, timeline of 1, any such event | 208 | 0 | 1262 MiB | 1 MiB | 1.5 s | 0.01 s |
| federation `/state_ids`, value recorded | 208 | 0 | 1262 MiB | under 1 MiB | 1.2 s | under 1 ms |
| federation `/state`, value recorded | 208 | 0 | 1262 MiB | 22 MiB | 1.6 s | 0.2 s |
| federation `/state`, value not recorded | 209 | 209 | 1262 MiB | 1261 MiB, with leave | 1.8 s | 1.5 s |
| the write of such an event | 208 | 208 | 1262 MiB | 1261 MiB | 1.5 s | 1.2 s |

Timelines and pages are still made under the mutex, which is the wait that is left. In a small room no request became
clearly slower. 685 requests by five users to one database, answered by both servers, differ only in the members of
`required_state` named above and in the order of events in lists of state. No such list names
a type and state key twice, so the order has no meaning.

### Positive Consequences

* The memory of an answer is a small multiple of its text, whatever the JSON looks like. This holds for the events that
  it carries, and for how a client's read finds them. It does not hold for a write that merges branches.
* Other users wait for one batch, not for the whole answer.

### Negative Consequences

* An event that merges branches still has its state before resolved once, when it is stored. That is under the mutex and
  needs no permit: 1.2 s and 1.3 GiB in the room above.
* In a room with a listed state, a sync whose timeline begins on it reads the room's state beside the group: with 10,000
  members 17 ms and 8 MiB for a small answer, against 11 ms and 5 MiB. And federation must resolve for more of the
  events with several `prev_events` there, with leave from its budget.
* While the answers in progress fill the budget, further large ones get 429. An answer that costs more than 256 MiB
  waits only for others of that size (ADR-0932).
* One answer alone may pass its budget: it takes twice the text of rooms that the server holds in memory already.
* The CPU time of a large answer stays. Choosing the events, and making the events of timelines and pages, are still
  done under the mutex.
* The text of timelines and pages exists before the answer asks for memory: by one thread at a time, because of the
  mutex.

## Links

* Reads what [ADR-0694](0694-the-state-before-an-event-is-resolved-and-stored-once-per-set-of-prev-groups.md) records
* Must not trust a state marked by
  [ADR-0917](0917-a-room-state-that-one-server-listed-is-marked-in-the-id-of-its-state-group.md), nor one held as in
  [ADR-0918](0918-an-event-is-never-rejected-for-a-state-that-one-server-listed.md)
* Uses [ADR-0932](0932-answers-with-a-users-stored-data-are-copied-as-text-and-share-a-budget-of-memory.md) and
  [ADR-0909](0909-a-response-may-carry-serialised-json-that-no-signature-accepts.md)
* Refines [ADR-0402](0402-unsigned-is-built-from-what-the-server-computes-never-stored-from-a-remote-pdu.md)
* Extends [ADR-0913](0913-text-in-a-client-request-target-is-utf-8-and-sync-leaves-out-what-it-cannot-serialise.md) to
  every answer with events
* [ADR-0658](0658-a-sync-serves-the-joined-rooms-that-can-have-news-and-the-most-recent-when-there-are-too-many.md)
* [ADR-0937](0937-a-response-has-one-deadline-and-a-user-two-costly-answers.md)
