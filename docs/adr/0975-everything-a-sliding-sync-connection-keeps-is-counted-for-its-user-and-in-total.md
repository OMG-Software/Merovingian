# Everything a sliding sync connection keeps is counted, for its user and in total

* Status: accepted; amends [ADR-0663](0663-a-sliding-sync-connection-keeps-a-bounded-number-of-bytes-of-its-lists.md) (its budgets counted only the lists of a request, and the connections of a removed device stayed)
* Deciders: James Chapman
* Date: 2026-12-25

Technical Story: security audit run-1 (2026-12-22), gigabytes of sliding sync state from one account

## Context and Problem Statement

ADR-0663 limits the list definitions of a connection to 64 KiB and those of a device to 256 KiB. A connection keeps much
more: for each list the room IDs of its window, and for each room what it was sent, both twice (the acknowledged state
and the one of the last response). It also keeps the names of room subscriptions, which were not checked. One account
could make the server keep more than 20 GiB, and signing out freed nothing. How is all of it limited, when an honest
user with thousands of rooms needs megabytes?

## Considered Options

1. Count everything against the 256 KiB of a device. A user with a few hundred rooms would be refused.
2. Limit the number of rooms in a window. The specification lets a list hold all rooms, and clients do that.
3. Keep the room IDs of the windows once, count everything, and give a user and the server a limit. Over a limit,
   connections that were not used for the longest time are dropped.
4. As 3, but refuse the new request.

## Decision Outcome

Chosen option: 3.

* **A window is a row of numbers.** `SlidingSyncWindows` holds each room ID of a response once. A list costs four bytes
  for each room and not a string.
* **`sliding_sync_state_bytes` measures both copies whole**, when a response is stored. A new field is added there.
* **The limits are 128 MiB for a user and 1 GiB for all** (`SlidingSyncLimits`). They are fixed, like those of ADR-0663.
  A connection for 2,000 rooms keeps about 5 MiB.
* **Over the limit of the user, the user's oldest connections go. Over the total, those of the user who keeps the most
  go.** The connection that is being answered stays. A client whose connection was dropped gets a full response, as after
  an hour without use. ADR-0663 rejected this for the budget of a device, for two connections could drop each other all
  the time. That budget stays and still refuses. The new limits are so far above honest use that this does not happen.
* **A connection that is over the user's limit alone is refused** with `400 M_INVALID_PARAM` and not kept.
* **A subscription must name a room ID** (`!`, at most 255 bytes), or the request is refused. Names in an extension's
  `rooms` and `lists` have the same limit of length.
* **The connections of a device end with its sessions**: at logout, device deletion, deactivation, a password change that
  signs devices out, and the reuse of a retired refresh token.

### Positive Consequences

* One account keeps at most 128 MiB, however many devices it has, and all accounts 1 GiB.
* One user cannot take the connections of others: the one who keeps the most gives way first.

### Negative Consequences

* Eight accounts at their limit reach the total. From then on they drop each other's connections, and an honest user who
  keeps more than they do is hit first.
* Each response measures the state, which costs about as much as the copy that is made of it anyway.
* The sizes are estimates of what the containers allocate. The buckets of a hash container are counted by their number,
  because they stay when its entries go.
