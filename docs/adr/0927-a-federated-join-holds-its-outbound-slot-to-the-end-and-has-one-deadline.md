# A federated join holds its outbound slot to the end and has one deadline

* Status: accepted
* Date: 2026-12-22

Technical Story: 22 December 2026 security audit, finding M-12. Refines
[ADR-0079](0079-client-triggered-outbound-proxying-runs-under-a-bounded-in-flight-budget.md),
[ADR-0155](0155-bound-send-join-key-fetches-by-the-shared-in-flight-cap.md),
[ADR-0622](0622-a-clients-federated-join-knock-or-leave-holds-a-client-outbound-slot.md) and
[ADR-0725](0725-a-decided-make-join-race-starts-no-further-calls-and-its-calls-end-at-the-race-deadline.md).

## Context and Problem Statement

ADR-0725 moved a join's client-outbound slot into the `make_join` race, so that workers which outlive the request still count.
The last worker then gave the slot back while the request went on: to `send_join` (up to `join_timeout`), the key fetches for
the answer, the store and the PDUs parked meanwhile. Neither the per-client nor the global limit counted that, which is the
longest part of a join. One client could hold every request thread with residents that answer `make_join` and then stall.

The steps had no common end either. The key fetches looked at their deadline only while they waited for an in-flight slot,
and one join never asks for more slots than there are, so an answer naming thousands of slow servers was worked through to
its end.

A deadline makes the order of the key fetches matter: what is asked for last may not be asked for at all. In the order of
the answer, thirty slow servers of members listed before the room's create event made a room impossible to join, on every
attempt. And a slot kept for minutes makes its key matter: counted by client address alone, one account with six addresses
could take all sixteen slots.

## Decision Drivers

* The limits count a join for as long as it uses a thread, a socket or a worker.
* A large, honest room must still be joinable over a slow link: `join_response_max_size` is 64 MiB and `join_timeout` 180 s
  because such rooms exist.
* No new configuration key.

## Considered Options

* Share the slot between the request and the race, and give the exchange one deadline of the race and two join time-outs
* The same, with `join_timeout` as the deadline of everything
* Take a second slot for `send_join`
* Wait for the race's losers before `send_join`

## Decision Outcome

Chosen option: the first.

* **Slot.** `OutboundSlotShare` is a share of a slot; the slot goes back when the last share is destroyed. `join_room` holds one
  until it returns, on every path and by exception too, and the race's workers hold one between them until the last has ended
  (`MakeJoinRaceState::adopt_slot`). A join through another resident (ADR-0287) does the same. A knock, a leave and the
  rejection of an invite start no background work and already keep their slot until they return.
* **Account.** These exchanges also take a slot by the user who acts (`admit_membership_exchange`), with the limit of one
  client, `client_outbound_max_per_client`. The second budget has no global limit, so nothing is counted twice against the
  first one's. Both slots live and go back together, and the refusal is the same 429. An application service is counted per
  user it acts for, not as a whole. The other users of the client-outbound budget end within 30 seconds and stay counted by
  address only.
* **Leaving.** A user must be able to leave a room and to reject an invite while joins hold every slot. A leave or a rejection
  takes the ordinary slots if it can (`admit_leave_exchange`). If it is refused there, it takes a slot of a small reserve nothing
  else uses: an eighth of the request threads, at least one, and one for each account. Only when that is full too is it answered
  429. With the caps of the ordinary budget (a half) and of the policy server (a quarter, at least two, ADR-0361) all full, some
  request threads stay free:

  | `request_threads` | outbound | leave reserve | policy server | free |
  |---|---|---|---|---|
  | 32 (default) | 16 | 4 | 8 | 4 |
  | 16 | 8 | 2 | 4 | 2 |
  | 8 | 4 | 1 | 2 | 1 |
  | 7 | 3 | 1 | 2 | 1 |
  | 6 | 3 | 1 | 2 | 0 |
  | 5 | 2 | 1 | 2 | 0 |
  | 4 (least allowed) | 2 | 1 | 2 | none, and one waits |

  With four threads the two older limits alone already add up to all of them.
* **Deadline.** `federated_join_deadline`: `join_race_deadline` (or `join_timeout` when it is 0) plus two times `join_timeout`,
  405 s with the default configuration. The race and `send_join` end at it, and no key fetch starts after it. The signature
  checks themselves have no deadline: they are this server's own work, bounded by the size of the answer. `send_join` never
  gets more than one `join_timeout`, and with a race deadline always gets a full one, whatever the race took; the rest, at
  least one `join_timeout`, is for the keys of both lists of the answer together, which is what ADR-0155 allowed each of
  them. With `join_race_deadline` 0 the race ends only with the whole exchange, so it can use up the time of the steps after
  it; an operator who wants the guarantee keeps the race deadline.
* **Keys.** The keys of `state` and `auth_chain` are fetched in one pass before either list is checked, so neither can use
  up the time of the other. The fetches start in this order (`JoinKeyTurn`, `send_join_key_turns`); a key several events need has
  the earliest turn of them:

  1. what the join depends on: the events the join event names in `auth_events`, the state's create event, power levels, join
     rules and the user's own membership, and everything these name through `auth_events`. That is what
     `authorize_send_join_answer` refuses the join for, and the rules the room would otherwise be stored without. Also the
     encryption, the server ACL and the history visibility, for want of which the join is refused as well
     ([ADR-0942](0942-a-join-is-refused-when-a-setting-that-protects-the-room-cannot-be-verified.md)), and what these name;
  2. the room's settings: other state with an empty state key, such as the name and the topic. They are not in the first turn,
     because the join is not refused for want of one;
  3. what the settings name through `auth_events`. A setting counts only if these do: its sender's join, or the invite behind that;
  4. other state that is not a member event. Any member may be allowed to set it, such as a call membership, so it may not
     delay the settings;
  5. members, and the rest of `auth_chain`.

  A turn does not wait for the one before it to end; that would make each turn wait for its slowest server. A fetch that has to
  wait for one of the process-wide slots of ADR-0155 can be overtaken by those started after it in the same window, at most as many
  as there are slots. The keys of a restricted join's authorising server are fetched before all this, when its co-signature is
  checked.
* **A key that is missing.** A key this server already holds is still used after the deadline. An event without its key is
  dropped, and the count is logged. If the join depends on that event, the join is refused with 502; a retry starts with the
  keys the first attempt did fetch. Any other event is left out and the join goes on. A knock's room state is checked under
  the knock's own deadline in the same way, without an order: nothing in it decides the knock.

A client gives up on a slow join long before the server does and asks again. The second request is answered
`429 M_LIMIT_EXCEEDED` while the first one runs, and succeeds at once when it has finished. That is why the deadline does not
have to fit a client's own time-out, and why it can favour the large room: what protects the server is the slot (three for a
client, half of the request threads for all of them), which a shorter deadline would only free a little sooner.

### Negative Consequences

* A client can have three joins of slow residents at a time, and a fourth answers 429 until one of them ends. This was the
  intent of ADR-0622.
* A key fetch that has started when the deadline passes runs to its own end, up to `remote_timeout` and the discovery before
  it: the resolver takes no deadline.
* A room with more slow key servers than the time allows is joined without the state events of the servers not reached. A member
  left out is not joined to the room as far as this server knows: the member's later events fail the auth rules here
  ("sender is not joined") until the membership is received again, and the member is missing from the member list, the
  device-list tracking and the servers this server sends its events to. A setting left out, such as the topic, is missing without
  a sign to the user; for want of one that protects the room the join is refused (ADR-0942).
* Slow servers in the part the join depends on can still make a room impossible to join. A resident can put them there, and it
  could refuse the join as well. An ordinary member can too, for the users that member invites: an invite brings the member's
  own join, the invite behind that, and so on. A chain whose keys take longer than the deadline makes the join fail with 502,
  where it succeeded, late, before there was a deadline. With the defaults (16 fetches at a time, at least 180 s for them)
  that takes about fifty servers that need a minute each. A user without that invite is not affected.
* Two devices of one user share the user's three slots, so a fourth slow join is refused whatever address it comes from.
* With every slot of a user taken, that user's remote leaves run one at a time. As many accounts as the reserve has slots can fill
  it with leaves that stall, each for at most two times `remote_timeout`.

## Pros and Cons of the Options

### `join_timeout` for everything

* Bad, because a slow race or a slow answer takes its time from the next step: a 64 MiB answer over 3 Mbit/s needs all of
  the 180 s, and a room that could be joined before could not be joined any more.

### A second slot for `send_join`

* Bad, because the second one can be refused after the resident has made its template, and because the limit would still not
  count the time between the two.

### Waiting for the losers

* Bad, because one unresponsive candidate would delay every join by the whole race deadline.
