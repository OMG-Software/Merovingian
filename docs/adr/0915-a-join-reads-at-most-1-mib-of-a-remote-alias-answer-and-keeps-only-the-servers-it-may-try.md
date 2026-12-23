# A join reads at most 1 MiB of a remote alias answer and keeps only the servers it may try

* Status: accepted
* Deciders: James Chapman
* Date: 2026-12-22

Technical Story: security audit, a directory answer of millions of server names compared pair by pair under the runtime lock

## Context and Problem Statement

`POST /join/{#alias}` for an alias of another server asks that server for the room ID and a list of servers. The answer could be
16 MiB, the limit of every outbound call. It was parsed under `runtime.mutex`, and each name was compared with every name
before it, also under the lock, three more times on the way to the join. `join_max_candidates` was applied only after that. One
user with a server of their own could stop this server for minutes. How much of the answer does a join use?

## Considered Options

* Keep at most `join_max_candidates` distinct valid names while reading, with the lock released, from an answer of at most 1 MiB
* The same with 64 KiB
* Only replace the pairwise comparison with a hashed set

## Decision Outcome

Chosen option: "Keep at most `join_max_candidates` names, with the lock released, from at most 1 MiB".

* `look_up_remote_alias` makes the request and reads the answer in one scope that has released every level of `runtime.mutex`. It
  refuses to parse if its thread still holds the mutex. The answer and its parsed tree are freed before the mutex is taken again;
  only the room ID and the kept names cross over. It is the only place that parses such an answer: `GET /directory/room/{alias}`
  passes it on unread.
* The answer's `room_id` must start with `!` and have at most 255 bytes, or the answer is malformed (502). No domain is asked
  for: a version 12 ID has none. The ID goes on into a join, which would store it.
* An entry that is no valid server name, a repeat, and this server's own name are passed over and take no place, so an answer
  that starts with nonsense does not hide a resident behind it.
* An answer of more than 65,536 JSON values is malformed (502). The 1 MiB of a real answer holds about 45,000.
* The lists of servers this file builds are deduplicated with a hashed set.

### Rejected: 64 KiB

A server answers with every server of the room; this one does too, without a limit. At about 23 bytes a name, 64 KiB is reached at
some 2,800 servers, and the largest public rooms have more, so honest joins would fail with 502. 1 MiB holds about 45,000.

### Rejected: only the hashed set

The answer would still be 16 MiB, parsed under the lock.

### Negative Consequences

* A room listed with more than about 45,000 servers cannot be joined by its alias, only by its ID with `via`.
* Of a long list only the first valid names are tried, in the directory's order, as before.
