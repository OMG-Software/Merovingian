# An event is never rejected for a state that one server listed

* Status: accepted
* Date: 2026-12-22

## Context and Problem Statement

Receipt step 5 authorises an event against the state before it, and an event that fails is stored `rejected` for good
(ADR-0285). When that state is a list one server gave (ADR-0917), the server that sends a message can choose the verdict
on events of others: a list without the newest administrator made this server reject her next ban or power-level change
for good, and with it every later list that named the rejected event. The specification gives no rule for a state that
cannot be computed. What verdict does such a state support?

## Decision Drivers

* A genuine event is never stored `rejected` because of what one server asserted.
* An event denied on such a state has no more effect than a rejected one: it is not shown, is no forward extremity and is
  not part of the state after it.
* An event denied on a computed state is rejected as before.
* The softer verdict must not become a way round a ban or a demotion.

## Considered Options

* Judge the event also on what this server holds and on the event's own auth chain (chosen)
* Store the event `soft_failed` whenever a listed state denies it
* Judge on the current state alone, without the auth chain

## Decision Outcome

Chosen option: "judge the event also on what this server holds and on the event's own auth chain". Step 4 is unchanged
and final. `judge_on_room_state` is the one place for steps 5 and 6, for `/send`, for fetched events and for
memberships from `/send_join`. S is the state before the event. H is the room's current state with the facts of the
event's auth chain that are newer than what it holds (`events::newer_facts_of_auth_chain`).

1. S was computed: as before. Denied by S is `rejected`; allowed by S and denied by the current state is `soft_failed`.
2. S was listed and allows the event: `accepted` if the current state or H allows it, else `soft_failed`.
3. S was listed and denies it, and H allows it both as it is and with what S may know that is newer: `accepted`, and **H
   takes the place of S**, so what the list left out is not carried on.
4. S was listed and denies it otherwise: stored `soft_failed`, but placed like a rejected event. The state after it is S
   without the event, and it is no forward extremity.

* **What is newer.** An auth chain is linked by hashes and cannot be made up, and a member or power-levels event names the
  one it replaces. So such an event is certainly newer than the held one if it descends from it, and certainly older if
  the held one descends from it. Otherwise the two were made without knowledge of each other, and nothing tells. H takes
  only what is certainly newer, only of these two kinds, and only where the auth rules allow it on H: no event of the
  chain is allowed by its own `auth_events` alone, as state resolution would.
* **Depth and time decide nothing.** Both are written by the sender of an event, and this server gives its own next event
  a depth that follows from theirs. A member who sends a message with depth 0 makes the administrator's next event
  shallow, and an older event then looks newer. With depth deciding for join rules, that opened a closed room to a kicked
  user and to strangers. Do not bring it back, not even to break a tie.
* **Join rules, third-party invites and every other key.** Nothing in these events tells which of two is newer. H has the
  value held here, or none: never one from the chain, not even for a key that H lacks.
* **The event's own key.** H must not lose a later event to an earlier one that arrives late. A membership or power-levels
  event is not allowed on H when the held one descends from it. For any other key the held one is kept unless the room's
  forward extremities descend from it, by their `prev_events` or in a state computed here: then the new event really
  comes after it, or the two are resolved. Without that, a held value that only a list named could be undone. An
  `accepted` value counts without a look at the graph: it was placed among the extremities when it was judged, and an
  extremity goes only when another event names it, so a late event is resolved with it and cannot simply replace it;
  what keeps an administrator's event from being placed is a cap that only his own server's events fill (ADR-0602).
* **The condition of case 3** is what keeps a banned user out: a list that holds the ban of a user this server still
  sees as joined denies him, and H, which lacks the ban, would allow him. So for each key the event is judged by, the
  event S has is put on H, unless it is certainly older (`with_listed_auth_events`). An event that is denied then may
  have been denied by S for a good reason, such as a ban made at the same time as a change of profile that is held.
* **S knowing something newer is no reason by itself.** The server that lists S chooses what is in it, and a user can
  always make another change of his own membership. If its mere presence counted, a member who lists one would keep out
  every ban of him by an administrator whom the list leaves out.
* **Limits.** For one event at most 1,000 events and 1 MiB of JSON are read, each parsed once, without a network call
  (`events::AuthChainEvents`). Nothing below a held member or power-levels event is read, and nothing at all when what is
  held for the event's keys is named by the event, or is not in its chain. That is told from which events name which.
  Past the limit the rest of the chain is left out, not the whole of it. The walk starts at the event, so the oldest
  events are cut, and a fact for a held key needs an unbroken line of events down to the held one. A sender who makes a
  chain long gains nothing that he would not have by not naming the events that are cut. Whether one event descends from
  another is followed over at most 10,000 events. Where that does not tell, the answer is the one that refuses.
* **Lists that name a rejected event.** An event stored `rejected` that a list names is judged again by step 4 alone, its
  auth events first, at most 100 for a list. One that passes was rejected only for the state before it: its status
  becomes `soft_failed` and the list can be used. One that fails refuses the list, as before. See rooms/v10.md,
  "Rejected events".
* **No second judgement is scheduled.** H already has every fact that can speak for the event.

### Positive Consequences

* A false or old list no longer makes this server reject a ban or a power-level change for good.
* An event wrongly rejected by an earlier release is repaired by the next honest list that names it.

### Negative Consequences

* The verdict differs from the letter of step 5: a denied event is `soft_failed`, or accepted in case 3.
* The room's current state is still the resolution of the listed state with the others. What a list leaves out can still
  be dropped from it, and a member who is lost that way is `soft_failed` until his membership is current again. Repairing
  that changes how state is resolved and is not decided here.
* H starts from the current state, so what a list already made the current state lose is missing from H as well, unless
  the event's auth chain supplies it.
* A join or an invite whose listed state has another join rule than the one held here, or one where none is held, is
  `soft_failed` when that list denies it. It was allowed before when its chain named a rule that looked newer.
* A topic, a join rule or another change under a listed state is `soft_failed` while the value held for its key is known
  from a list only, and the list denies the event. A delivery of the held event by its own server changes nothing: it is
  current, so it stays an `outlier` (ADR-0919). The next message of the sender heals the room, since it names the
  extremities and is accepted with H as its state. What was `soft_failed` until then stays lost and must be sent again.
* The same holds for a value that came with `/send_join`, once more than 1,000 events have followed it that rest on a
  list.
* A list can hold a forged event that its author no longer has the power for, such as a kick of the administrator that
  cites the author's old power levels: step 4 allows it. It counts as something S may know, so a *former* moderator can
  keep the ban of an administrator `soft_failed` where the list leaves her newest events out. A user who never had that
  power cannot.
* A member who joined in a gap before the room became invite-only is `soft_failed`: her join is not allowed on the
  invite-only state, and the order in which the two happened is not known here.

## Pros and Cons of the Options

### Always `soft_failed`

* Bad, because the ban of the attacker would still not take effect: not rejected, but ignored.

### Depth or time where the events have no link

* Bad, because the sender chooses both. See "Depth and time decide nothing".

### The current state alone

* Bad, because a promotion this server never received would be missing, although the event itself names it.
* It is not enough to add the chain's events without a test of descent: the auth chain of a former administrator holds the
  power levels of her time.

## Links

* Builds on [ADR-0917](0917-a-room-state-that-one-server-listed-is-marked-in-the-id-of-its-state-group.md)
* Refines [ADR-0069](0069-spec-conformant-state-ids-fallback-via-event-auth.md) and
  [ADR-0285](0285-a-pdu-already-stored-is-answered-as-handled.md)
* Spec: `docs/matrix-v1.19-spec/server-server-api.md`, "Checks performed on receipt of a PDU", "Rejection", "Soft failure"
* Tests: `tests/unit/test_auth_chain_facts.cpp`, `tests/integration/test_peer_asserted_state_flow.cpp`
