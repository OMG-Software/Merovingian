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

* **Choose.** Under `runtime.mutex` a reader only collects references (`StateEventRefs`): the event's position in the
  event table and its `replaces_state`. Type, state key and sender are tested on the rows. A reader that needs a few
  events never parses the others.
* **Ask.** An answer asks once, for everything it carries, with `acquire_answer_memory`, the budget of ADR-0932: twice
  the text and 384 bytes for each event. It asks before it changes anything (a delivered to-device message, a lazily
  loaded member, the position of a sliding sync connection). A refusal is 429 `M_LIMIT_EXCEEDED` with `Retry-After`, and
  the same request can be sent again. An answer that costs 2 MiB or less needs no permit, and any answer is admitted
  when no other holds one, so no room is too large to read.
* **Write.** `append_state_events` runs without the mutex. It takes the lock for each batch of at most 256 KiB or 512
  events, copies their text, lets it go, and then parses, writes and frees one event after the other.
* The answer holds the state of one moment, that of the choice, which is also that of `next_batch`. An event redacted
  before its batch is copied comes in its redacted form.
* **Rows of the event table are never removed while an answer can name them.** A position is only good for that long.
  The main process removes none. `EventTable::removals()` counts them all the same, and an answer whose count differs is
  a 500 and not another event.
* An event that cannot be read or written is left out and counted in the log, as ADR-0913 has it for `/sync`. Before,
  `/state` answered 500 for the whole room, and others sent `{}`.
* The events of timelines and pages (`/messages`, `/context`, `/search`, sticky events) need the viewer's own `unsigned`
  members from the store. Each is still made under the mutex, but it becomes text at once, so there is one tree, and its
  text is part of what the answer asks for.
* `required_state` of sliding sync carries `replaces_state` and `redacted_because`, and no longer the viewer's
  `membership`, `prev_content` and `transaction_id`, like `state` in `/sync`. This refines ADR-0402. The specification
  lets a server omit `membership`, `prev_content` is optional, and `transaction_id` is for the echo in a timeline.

Option 2 closes honest rooms for ever. Option 3 loses state: `next_batch` moves on, and a room that was left out comes
back with its next event only, and without its state (ADR-0658). Option 4 holds the mutex for as long as 36 MB take to
copy and needs one copy more.

Option 5, a write limit, is not needed once a read costs what the text costs, and it does harm. Honest rooms hold more
than the attack needs. State from other servers cannot be refused without splitting the room. A total for the room can
be filled by anyone who may write state, and then its moderators can set nothing; exempting bans, kicks and invites
opens it again, since their content is free. That one account can make the store grow is another question, and not only
one of state: messages stay in memory just the same. It would need a quota over all events of a user.

### Positive Consequences

* The memory of an answer is a small multiple of its text, whatever the JSON looks like.
* Other users wait for one batch, not for the whole answer.

### Negative Consequences

* While answers of more than 512 MiB in total are in progress, further large ones get 429.
* One answer alone may pass the budget: it takes twice the text of rooms that the server holds in memory already.
* The CPU time of a large answer stays. Choosing the events, and making the events of timelines and pages, are still
  done under the mutex.
* The text of timelines and pages exists before the answer asks for memory: by one thread at a time, because of the
  mutex.

## Links

* Uses [ADR-0932](0932-answers-with-a-users-stored-data-are-copied-as-text-and-share-a-budget-of-memory.md) and
  [ADR-0909](0909-a-response-may-carry-serialised-json-that-no-signature-accepts.md)
* Refines [ADR-0402](0402-unsigned-is-built-from-what-the-server-computes-never-stored-from-a-remote-pdu.md)
* Extends [ADR-0913](0913-text-in-a-client-request-target-is-utf-8-and-sync-leaves-out-what-it-cannot-serialise.md) to
  every answer with events
* [ADR-0658](0658-a-sync-serves-the-joined-rooms-that-can-have-news-and-the-most-recent-when-there-are-too-many.md)
* [ADR-0937](0937-a-response-has-one-deadline-and-a-user-two-costly-answers.md)
