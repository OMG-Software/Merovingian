# A user's profile changes are sent at once twice in five seconds, and a request sends to four rooms

* Status: accepted; amends [ADR-0353](0353-a-profile-change-holds-the-runtime-lock-for-a-fixed-share-of-the-users-rooms.md) (the request's share, the pace of the job, and the effect of names that alternate)
* Deciders: James Chapman
* Date: 2026-12-25

Technical Story: security audit run-1 (2026-12-22), one user who keeps changing their display name slows every request

## Context and Problem Statement

ADR-0353 limits the rooms that a request sends a profile change to, to 16. Each room costs four commits, and the profile
and the presence cost three more, so one change made 67 commits in one hold of `runtime.mutex`. The next change had 16
rooms again, and nothing limited how often a user changes their profile. One account that alternated two names delayed
every other request by about a second. ADR-0353 says that the lock stays available in this case. It did not.

## Decision Drivers

* One change makes a small fixed number of commits in one hold.
* One account cannot repeat the work of a change faster than a set rate.
* A change is never lost, and an ordinary user in a few rooms sees it at once.

## Considered Options

1. A window for each user, a smaller share for the request, and a job that rests in proportion to its work.
2. Only a smaller share. It lowers the cost of each change, and an attacker sends more of them.
3. 429 for a change inside the window, as for `PUT /presence` (ADR-0876). A profile is not presence: the last change is
   the one that the user wants, and clients set the name and the avatar one after the other.
4. All the events of a request in one transaction. `send_event_as_user` commits, tells the workers and queues the
   transactions of one event. One event that fails would take back the others, against ADR-0182.

## Decision Outcome

Chosen option: 1.

* `ProfileChangeWindows`: a user's first change starts a window of 5 s. Two changes in it are sent at once, because a
  client that sets up a profile sets the name and then the avatar. Any other is stored, which is one commit, and the
  answer is 200.
* When the window ends, the `profile-propagation` job sends the profile as it is then to all rooms, once, and the
  `m.presence` update that the request left out. The names in between have no event. A user waits once: any
  change while an earlier one still waits is sent with it, also one made after the window ended and before the job ran.
  An `m.presence` update that cannot be stored is not repeated, as a room that fails is not (ADR-0182). Whatever
  changes the user's presence next carries the profile.
* `profile_propagation_sends_per_request` is 4 instead of 16, so a request makes about twenty commits at most.
* The job leaves the lock free for at least four times as long as it held it (`profile_propagation_pause`), and not
  less than 5 ms. A pause of 5 ms alone left the lock taken for most of the time on a disk that commits slowly.
* This holds for `PUT` and `DELETE` of `displayname` and `avatar_url`, which all go through `propagate_profile_change`.
  The other profile fields are in no event. They cost one commit and send nothing.
* There is no limit on the number of windows. Each is for a local user who changed their profile in the last 5 s, and
  the server holds all its users in memory.

### Positive Consequences

* One account makes at most two short holds for its rooms in 5 s, whatever it sends. The job's share of the lock does
  not grow with the number of accounts.

### Negative Consequences

* A user in more than four rooms sees the change arrive in the others over time: this takes back the "every room updated
  before the answer" of ADR-0353 for users in 5 to 16 rooms. With a commit of 1 ms the job reaches about 50 rooms a second.
* A user in very many rooms waits longer for the last of them than before.
* A third change in 5 s is seen by others up to 5 s later.
* Many accounts that alternate names keep the job busy, and other users' changes wait their turn, as before.
* A restart forgets a change that waits, as ADR-0353 says of the queue. The profile itself is stored.
