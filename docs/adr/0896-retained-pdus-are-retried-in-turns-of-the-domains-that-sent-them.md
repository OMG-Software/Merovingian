# Retained PDUs are retried in turns of the domains that sent them

* Status: accepted
* Date: 2026-12-22

## Context and Problem Statement

`retry_deferred_pdus` took the first 32 due rows in the order they were received and tried them one after the other,
each for up to `security.federation.backfill.timeout` (45 s). A server that retained many PDUs early and then stopped
answering used the whole pass, 24 minutes, and was first again in the next one. The PDUs of other servers waited behind
it and could expire untried. ADR-0949 sends more PDUs to the retry job, so it matters more whose turn it is. The same
server could also fill the retained set (then 1000 rows, 100 of one room, 16 MiB of JSON), after which no other server's
PDU was retained and its sender was told that it failed, so that it never sends it again. And whoever sent a retained
PDU again became the server it was asked of.

## Considered Options

* Turns by registered domain, several retries at once, and limits whose largest holder gives way (chosen)
* Turns by server name, one retry at a time, and a fixed share of the set for each name
* Turns by room
* Count a row for the server of the event's sender instead of the server that sent the PDU

## Decision Outcome

Chosen option: "turns by registered domain, several retries at once, and limits whose largest holder gives way".

* **Several at once.** The job has 4 threads, one for each recovery it may have running (ADR-0949). Each takes its next
  PDU under the lock. A silent server holds one of them, and accounts that are not trusted at most two.
* **Order.** First a PDU that misses nothing any more: its retry needs no network and no place, so it is tried even
  while its sender is paused. Then the accounts of ADR-0949 in turn, each with the name chosen below. Trusted names come
  first, the one whose account used the least time before the others. Then whoever has waited longest, since the last
  recovery of its account or since its oldest due PDU arrived; a costly name counts as if it had begun to wait 10
  minutes later. So everyone who failed once does not stand before a server that asks for the first time, and a costly
  one still has its turn.
* **Within an account the names that have answered go first**, then the name that was tried longest ago, or, when it was
  never tried, whose oldest due PDU arrived first. A name is a host with its port. When the names that answer have used
  their time (ADR-0949), one that has waited 10 minutes longer goes before them, so that they cannot keep a neighbour
  out for ever. Within a name the row with the fewest attempts comes first.
* **A refusal by this server is no attempt.** When a retry ends because this server had no room for it, such as for one
  more key lookup (ADR-0949) or to read an answer (ADR-0910), the PDU keeps its attempts. It waits as long again as it
  has been kept, 30 s to an hour.
* **A paused name is passed over**, not its account, and its rows are not charged an attempt, because ten attempts drop
  a row.
* **Limits.** 2000 rows, 500 of one room and 32 MiB of JSON (before: 1000, 100 and 16 MiB). One event that reaches this
  server late gives every server behind it a gap at the same moment, so a room must have a row for each of its servers.
* **An answered PDU does not give way for lack of room.** This server has said that it took the PDU, so its sender never
  sends it again. When a limit is reached, the newest row of the domain that holds most of what is limited goes, but
  only a domain with several rows gives way, and only while it still holds more than the newcomer's would. Otherwise the
  same is asked of the hosts inside the newcomer's own domain. Otherwise the newcomer is refused, and its sender is
  told.
* **What a trusted domain holds counts an eighth**, and the only row of another domain does give way to it. A domain is
  trusted here when one of its names is, so a /24 when one of its IPv4 addresses is, although each of those is an
  account of its own (ADR-0949): this only decides how the table is shared. Otherwise
  500 domains with one row each could keep a room closed for the servers that are known to answer. A row that goes is
  logged and audited like an expired one.
* **The server of the event's own sender takes over.** It is sure to have the history, and no other server may decide by
  sending the PDU first whether it is ever placed. When it sends a retained PDU, the row becomes its own and has all ten
  attempts again; the time it was received stays, so the 24 hours do too. An attempt that was running with the server
  before is not counted.
* **Otherwise the first origin stays**, unless the last recovery of that exact server ran out of time and the new
  sender is trusted. "Not failed" would not be enough: an attacker's fresh domain has not failed either, and would
  take over every row of a server that is down.

* **Rows that expire go one at a time**, each under its own hold of the runtime lock. A sender that fills the set at
  once makes it expire at once. Measured: 2000 rows took 6 to 7 s, which one hold would have cost every request.

### Many domains with one row each

500 domains, each with one row, fill a room, and 2000 the set. Nobody loses a row by that. A server that is not known to
answer is then refused with an error for a further PDU with a gap, until a row is placed or dropped. One that is known
to answer gets a row only at the expense of domains that are not, up to eight rows of the room. When those that fill it
are known to answer too, it is refused like any other. Any answer in time counts, also "not found", so that is cheap to
reach: 500 networks of IPv6 addresses that answered 404 were all trusted, and no row was left for a known server.

### Positive Consequences

* A row of an honest server waits for the turns of other domains, not for what they have retained.
* A server that shares its domain with silent ones waits for the recovery that runs, not for all of theirs, once it has
  answered. Before that it waits for the names tried less recently, 5 s for each new one.
* No sender can fill the set or a room for the others, and one alone may use all of it while nobody else needs it.

### Negative Consequences

* A row this server answered for can be dropped before its retries are used up. Only a sender that holds several rows
  loses one this way, or one that is not known to answer, to one that is.
* All servers named by an address share one place: with k silent ones among them, an honest one waits for up to k
  recoveries of 5 s when it asks for the first time. For the limits an address counts as its network (a /24 or a /48).
* At a limit each new row costs a pass over the set for every row that goes (at most 2000 rows, no JSON is
  parsed). Measured: 1.4 to 1.8 ms under the runtime lock with 2000 rows.

## Pros and Cons of the Options

### Turns by server name, one retry at a time, and a fixed share

* Bad, because names are free: `evil.example:9001` and `evil.example:9002` had two turns and two shares.
* Bad, because one silent server held the only thread for 45 s, and a fixed share of the set did not limit the 100 rows
  of a room.

### Turns by room

* Bad, because the sender chooses the rooms its PDUs name, so one server could take many turns.

### Count a row for the server of the event's sender

* Good, because the event's signature proves it, so nobody can move a row by sending it again.
* Bad, because the history is asked of the server that sent the PDU. Its silence would be held against the author's
  server, which nobody asked. Once that server sends the PDU itself, the row is its own.
* Bad, because any member of a room can send on the events of others: it could use up the share of an honest server with
  that server's own events.

### Let the newest unknown row give way to every newcomer

* Good, because nobody new is ever refused.
* Bad, because the rows that go are PDUs this server has answered for, and the servers need not be hostile. Measured
  with 190 honest servers that had one gap each at the same moment, under the limits before: 125 to 129 PDUs were placed
  and the others were lost.

## Links

* Refines [ADR-0165](0165-retain-unresolved-federation-pdus-and-retry-them.md): its limits are shared, and its retry
  gets an order
* Refines [ADR-0949](0949-a-recovery-of-missing-pdu-history-needs-a-permit-and-nothing-waits-for-one.md)
