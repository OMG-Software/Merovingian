# A recovery of missing PDU history needs a permit, and nothing waits for one

* Status: accepted
* Date: 2026-12-22

## Context and Problem Statement

An inbound PDU that names a `prev_event` or `auth_event` this server lacks starts a recovery: `ingest_pdu_event` asks
the sending server for the history, for up to `security.federation.backfill.timeout` (45 s). The sending server decides
how long that takes. Meanwhile the `/send` holds a request thread of main, a relay thread of the federation worker and
a handler thread of main, and a parsed answer of up to `backfill.response_max_size`. Nothing counted the recoveries, so
one server could hold every thread with a few dozen small transactions, and one transaction of 50 PDUs could hold its
threads for 50 times 45 s. How much may recoveries hold, who gets a place, and what happens to a PDU that gets none?

## Decision Drivers

* An honest PDU with a gap must still be filled within its own `/send`, whatever other servers do.
* A PDU this server answers for with no error must not be lost.
* A thread that waits for a place is a thread held, so a queue would move the problem, not solve it.
* Server names and ports are free, so a limit for each name is no limit.
* A registered domain is a guess, and servers of different owners can share one. So it may decide how capacity is
  shared, and never which server is paused.

## Considered Options

* A permit for each recovery that is given at once or refused, by what the sending server has shown and what its
  domain has used (chosen)
* The same, with every server of a domain judged and paused together
* The same with every sender treated alike
* A queue for a place
* Refuse a second `/send` of an origin while its first is in progress
* A limit on the request threads the federation listener may use

## Decision Outcome

Chosen option: "a permit that is given at once or refused, by what the sending server has shown and what its domain has
used". Two things are kept apart. What a server has shown, and so whether it is paused, belongs to its exact name, host
and port. The *account* of the name limits what its names hold together: places, recoveries and seconds of waiting.

* **Places.** `PduRecoveryPermit::try_acquire` gives `pdu_recovery_cap(relay_threads)` places in all: a quarter of
  `federation.worker.relay_threads`, at least 1 and at most 8. The retry job has 4 places of its own
  (`max_pdu_retry_recoveries`), so it proceeds while the others are held. The permit is held until the recovery has
  returned. A caller that stopped waiting for its `/send` does not free it, because the threads and the memory are
  still in use. The places are counted for the process, as the threads are.
* **One for each account.** An account is the registered domain of the server name, whatever its names and ports and
  whether a request or the retry job asks (`federation::destination_domain`). For a server named by an address it is
  the IPv4 address, however it is written, or the /48 of an IPv6 address. All addresses together have one place,
  because an IPv6 allocation can hold thousands of such networks.
* **What a name has shown** (`PduRecoveryLedger`), measured by the permit itself when it is destroyed. A recovery that
  ended before its time was up is an answer, one that used all of it a failure. A name that has not answered gets 5 s,
  and twice as much after each failure, up to `backfill.timeout`, so that an honest server that needs longer gets it.
  After a failure that name gets no place at all for 30 s, then 60, 120 and at most 240 s. No other name is paused.
* **What an account has used.** Two sums, each forgotten at one second in a minute: the time of names that answer, and
  the time that names without an answer let run out. The second never counts against a name that has answered.
* **Standing.** A name is *trusted* when its last recovery was an answer and the names of its account that answer have
  used at most 10 s lately. It is *costly* when its last recovery failed, when those 10 s are used up, or when it has
  not answered and its account still owes for silent names. Otherwise it is *unknown*.
* **Who gets a place.** Names that are not trusted hold at most half of the places. A costly one gets none of the
  places for requests, only its turn with the retry job (ADR-0896). Otherwise those that have failed would take the
  places that come free from a server that asks for the first time, and one domain could send a new silent name each
  time.
* **Keys of others are not the name's failure.** The events a server delivers were written by others, whose keys are
  asked of their servers (`federation::RecoveryKeyScope`). What a recovery waited for any other name says nothing of
  the server that was asked. What it waited outside the account is not the account's use either. Inside, it is, or a
  domain could hold a place for nothing with the keys of its own names.
* **A key server gets 3 s** in a recovery, discovery included and never more than the recovery has left
  (`federation::RecoveryKeyServers`, in memory). A time-out pauses that exact name for all recoveries for 1 minute,
  then 2, 4 and at most 60; after a pause one recovery asks and the others go on without it. A key ends the pause,
  whoever got it.
* **What key servers may cost.** The names of one domain, or all addresses, that have never given a key can cost all
  recoveries together 15 s lately, forgotten at one second in a minute. A name that has given a key, or whose key is
  stored, does not count there and is not refused for what they used: it has 15 s of its own. All such names of one
  domain together have 60 s, because a key is cheap to serve: without a limit two domains, one that delivers events
  and one of names that gave a key once and are silent since, could hold a place for ever at no cost.
  A refused lookup fails before it counts against `security.federation.key_resolution_*`, which all recoveries share.
* **Half of the shared budget for one domain, while another asks too.** The recoveries of all servers share one
  `key_resolution_*` bucket. A domain that delivers events may use half of it in a window, rounded down and at least 1,
  if another delivering domain asked in that window or in the one directly before, whether it was given a lookup or
  refused, by a limit or by the pause of a key server. More is refused as the total is. A domain that is alone may use
  the whole total: with half of it one honest server that relays events of 60 authors waited 192 s instead of 69 s, and
  nobody gained. So a domain that finds nothing left has room when it asks again in the next window. Of the domains that
  asked only the first is named, and whether there were more, so refused ones cannot make this grow. This only adds a
  limit. A bucket of its own for each domain would have let N domains cause N times the lookups.
* **A lookup that a recovery may not wait for is made outside it.** After a time-out, after a lookup that had less than
  3 s, and after a refusal for what was used, the name is queued (`federation::RecoveryKeyQueue`). Four threads of the
  retry job's own look the names up without `runtime.mutex`, and remember what they find like any other lookup. The
  event stays retained, and its next try finds the key: a key that is found wakes the retry job, which also looks every
  30 s, because nothing else announces a PDU whose recovery ran and failed. It slept up to 5 minutes before. A name
  that gives no key is paused as after a time-out, so it is queued at most once in its pause.
    * A name gets 10 s first, which serves a slow server and one whose port 443 drops packets. Only if that is not
      enough it gets one of twice `security.federation.remote_timeout` (ADR-0941), at most two at a time. With the long
      time at once, a few dozen silent names would keep all others waiting for a quarter of an hour.
    * The domains that delivered the events take turns, one lookup each while others wait, whoever waited longest
      first. Within one its parts take turns, then the domains of the names, then their parts. A part is the name one
      label below the domain, or the network of an address (a /24, or a /32 of IPv6): names below that and ports are
      free. So a server that delivers events of ever new silent names, whosever domain they lie below, holds up only
      what it delivers itself. Short and long lookups have turns of their own: counted together, the short ones that
      run decide each time who gets the next long one, and pass over the same domain again and again.
    * At most 128 names wait for the short lookup and 16 for the long one. When one is full, the newest name of
      whoever holds most gives way, in the order of the turns. Otherwise the newcomer is not queued, and its event's
      next try queues it.
    * The price: names of one domain that a hundred servers deliver hold up the hundred, not the domain. In a simulation
      of 14 attacks under four loads that case places 37 of 48 honest events, the order "domain of the name first" all
      48. But that order places 24 where one server delivers names of ever new domains, and this one 48.
    * Rejected, with the events placed in the worst of four targeted attacks and in 60 random mixes: the domain of the
      name first (24 of 48; 394 of 1440), whoever of the two holds more (0; 323), and the two in alternation (10; 673).
      This order: 21; 935. Its worst case is sixty servers that all deliver names of ever new domains.
* **Only recoveries learn from this.** Every other lookup, such as the one for a PDU its own server sends, has its usual
  time. A failure that only shows a lack of time is not remembered for them, neither for the key nor for the server's
  discovery. A server that is found although its `.well-known` request ran out of time serves whoever would wait no
  longer for that request ([ADR-0928](0928-discovery-and-the-request-of-one-outbound-call-share-its-time-out.md)).
* **Cut short is not a failure.** When the request, or the key servers of others, left the server less than half of its
  time, nothing is concluded.
* **No permit.** The PDU is retained exactly as one whose recovery failed (`deferred_pdus`, ADR-0165), nothing is
  asked of the network, and the retry job is woken.
* **One time for one request.** The PDUs of a transaction share one `backfill.timeout`, counted from the start of the
  request (`PduRecoveryScope`). A federation worker relays each PDU in a frame of its own, so the frame carries the
  time the request has used as `recovery_used_ms`. Main takes it off its own `backfill.timeout`: a worker can only
  shorten the time. The PDUs parked while a join was pending share one time in the same way
  ([ADR-0929](0929-pdus-parked-during-a-join-share-one-recovery-time-and-the-rest-is-retained.md)).
* **`PduSink` is unchanged.** The deadline and the place the retry job reserved reach ingestion through a scope on the
  calling thread, not through a new parameter of every ingestion function, because ingestion runs on the thread that
  handles the request.

The ledger holds at most 1024 accounts and 4096 names, the table of key servers the same, in memory only. When names are
full, one goes from the account that has most, first one that has not answered. When accounts are full, the one that
changed longest ago goes, one that has a trusted name only when no other is left, and an address before a domain. So a
flood of new names or addresses cannot push out a server that is known to answer. After a restart every name starts as
unknown, which costs an honest server at most the wait described below.

### When a server is refused because of another

No name is paused, or judged, for what another did. What remains are bounds that others can fill, and each only delays:

| Bound | What happens to the PDU or the lookup |
|---|---|
| all places, or the half for names that are not trusted | retained, the retry job has places of its own |
| one recovery for each account, one for all addresses | retained, its turn comes in the order of ADR-0896 |
| 10 s for the names of an account that answer; what an account owes for silent names, for those that have not | no request place; turns with the retry job |
| 15 s for the names of a domain without a key, 60 s for those with one | looked up from the queue |
| the places in the queue, and the turns of whoever delivered the same events | queued again by the next try |
| `key_resolution_*`, shared by all, half of it for one delivering domain while others ask | the PDU is refused with 503, so its sender repeats it; a retained one loses no attempt; the queue has a budget of its own |
| the retained PDUs (ADR-0896) | refused with an error, so its sender knows |

### What an attacker with N domains can still do

| Domains that | Hold | Effect on others |
|---|---|---|
| never answer | 5 s of a request place, and again only when that is forgotten, after 5 minutes, whatever names they use. Then turns with the retry job: 5 s for a new name, up to 45 s for an old one | trusted servers: none. A server's first gap waits for the unknown domains before it: about N x 5 s / 6. After that round it is filled within its `/send` |
| answer just in time | at least 10 s until they are costly, and up to 55 s if the last recovery before that takes its whole time, then turns with the retry job behind everyone that is not costly | a server's first gap waits for the recoveries that run and for the N domains to use up their trust: about N x 12 s / 12 for domains that take 4 s each time |
| write events whose keys are not answered for, which any server delivers | 15 s of the places of others, or 75 s when their names have given keys before; then a sixtieth of one | the server that delivers them keeps its trust and loses only that time |
| keep their trust | a sixtieth of a place each | 8 of them take every request place once, for at most 45 s; to do it without a break takes about 480. Gaps then go to the retry job |

A transaction that gets no place is answered at once in every case, and requests without a gap are not affected.

Measured with honest servers that send a gap every 15 to 20 s. Every one was placed; the slowest took:

| Attack | Slowest |
|---|---|
| 8 domains that never answer | 0.1 s |
| 100 domains that never answer | 70 s, in earlier runs up to 85 s |
| 10 and 20 domains that answer with events of a server whose keys are silent, its port 443 silent too or not | 11 s and 16 s |
| a member whose event with a silent key every honest server delivers, every 50 s | 4 s |
| the same every 60 s, and 40 domains that never answer | 0.1 s |

### A slow honest server

A server that needs longer than 5 s to answer gets its history late, not never. Its first recovery fails, the pauses and
the doubled times follow, and from its first answer on it has the full time. Measured with three such servers and three
gaps of each: answers after 8 s, all placed after 70 s; after 30 s, all placed after 400 s. Before this decision the
`/send` itself waited for them. A server that answers in less than 5 s has its first gap filled at once, and with many
such gaps uses up its trust (10 s) and gets the later ones in its turns.

### Positive Consequences

* At most 8 recoveries for all senders together and one for each account, so three quarters of each pool stay free.
* A server that has answered once is not affected by silent servers of other domains, however many there are.
* A transaction ends after at most one `backfill.timeout` of recovery, however many of its PDUs have a gap.

### Negative Consequences

* The first gap of a server this process has not asked before can wait for the turns of unknown domains.
* A server that sends many slow gaps at once has the later ones filled by the retry job, one after the other.
* A silent server still delays the others of its domain, one customer of a hosting domain the other customers: they
  share one recovery at a time and their seconds. Servers named by an address do too, because they share one place.
* `destination_domain` knows a fixed list of registry suffixes, not the public suffix list. Owners under a suffix that
  is missing there share one account. Measured under such a suffix with three honest servers that send a gap every 30 or
  60 s: all 20 were placed, after 7 s at most beside 60 silent servers of one PDU each, and after 37 s at most beside 8
  silent servers that each send one every minute.
* An event whose key server is slower than 3 s is not placed within its `/send`. Measured with a new key ID
  every 20 s: 15 of 15 were placed after 8 s at most, both with a key server that takes 4 s and with one whose port 443
  drops packets.
* A name can have its own 15 s of waiting once it has given a key, so one domain can cost the recoveries up to 60 s
  more than one whose names never answer.
* The system's name resolver takes no time limit, so a lookup can overrun its 3 s by one name query. The overrun counts.
* The server stops only when the recoveries that run have ended, as before. Measured from the signal to the end: 35 s
  with 45 silent servers (60 s before this decision). A lookup made outside a recovery is waited for too: 8 to 13 s in
  its short form, 57 s in its long one. A shorter stop needs outbound requests that can be cancelled.
* Four threads more in main, almost always idle. The retry job's own would let retries wait for a key server.
* Two or more domains that deliver events of ever new names can still use up the `key_resolution_*` budget of all
  recoveries. While they do, an event whose key is not stored is not placed by a recovery, as before this decision; gaps
  that need no new key are filled at once. Measured with one such domain in three runs each: beside names that fail at
  once, over 9 minutes, all 17 events that needed a new key and had time for a retry were placed, a third to two thirds
  of them with the first retry, after 31 to 38 s; beside silent names 11 of 11 at once (none of 12 before this
  decision).
* One such domain that is alone and fills every window can refuse the event of an honest server, and refuse it again
  whenever that server repeats it more than two windows later, because the server then counts as new. That is no worse
  than before this decision. Measured with random phases in three runs: 19 of 36 first tries were refused (19 of 37
  before), and all events were placed in the end, the slowest after 506 s. Keeping a few lookups back from a domain that
  is alone was considered and not taken: it makes an honest server that is alone slower in every window.
* One server that delivers the history of a room with many servers has its keys looked up at half the former rate while
  other servers ask for keys too. Events of 60 authors with new keys took 192 s instead of 132 s while a second server
  asked every 30 s; that second server had 7 of 7 events accepted instead of 3 of 15. Alone it is as fast as before: 60
  authors 69 s, and one gap of 45 authors 66 s.

## Pros and Cons of the Options

### Every sender treated alike

* Good, because nothing has to be remembered.
* Bad, because 8 silent names then hold every place, and the retry job as well. Measured with 8 silent servers of one
  PDU each: 5 of 24 honest PDUs with a gap were placed in 8 minutes.

### A queue for a place

* Bad, because the waiting transactions hold the threads the permits are there to protect.

### Refuse a second `/send` of an origin while its first is in progress

* The specification would allow it: a sending server must wait for the answer before it sends another transaction.
* Bad, because it is not needed. Without a permit a further transaction ends at once, so it holds nothing.
* Bad, because a sender whose own request timed out sends its transaction again while the first still runs, and would be
  refused for it.

### A limit on request threads

* Bad, because it does not separate a transaction that waits from one that works. With recoveries bounded, the request
  threads they hold are bounded by the same number.

### Hold the wait for a key against the server that delivered the event

* Good, because nothing more has to be measured.
* Bad, because any member of a room can then use up the trust of the honest servers in it: it withholds one event from
  this server and keeps its own key server silent. Measured with such an event every 50 s: 19 of 36 gaps of three
  honest servers were placed.

### Every server of a domain judged and paused together

* Good, because names are free: a domain has one failure and one pause however many it uses.
* Bad, because the domain is a guess. Under a suffix that is missing in the list, or under a hosting domain, one silent
  customer paused all the others. Measured with 8 silent servers under one such suffix and one PDU a minute from each:
  none of 20 gaps of their honest neighbours was placed, and none with 60 silent servers of one PDU each. The same
  happened to `h150.net` when `h150.net:9999` was silent, and to every address when one was.

### Remember a silent key server by its name and key ID

* Bad, because a key ID is free. The general memory of failed key lookups works that way, and a new key ID starts a new
  wait of `remote_timeout`.

## Links

* Refines [ADR-0165](0165-retain-unresolved-federation-pdus-and-retry-them.md): a PDU is also retained when no recovery
  could start
* Refined by [ADR-0950](0950-the-worker-runs-mains-fetches-on-a-pool-no-request-waits-in.md),
  [ADR-0896](0896-retained-pdus-are-retried-in-turns-of-the-domains-that-sent-them.md) and
  [ADR-0941](0941-a-full-key-lookup-outside-a-recovery-has-the-remote-timeout-for-well-known-and-again-for-the-key.md)
