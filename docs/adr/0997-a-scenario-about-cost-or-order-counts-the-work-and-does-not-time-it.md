# A scenario about cost or order counts the work and does not time it

* Status: accepted
* Deciders: James Chapman
* Date: 2027-01-01

## Context and Problem Statement

Two scenarios depended on how fast the machine was, and the OpenBSD job on `main` failed on both in one run.

* The one on withdrawals ([ADR-0945](0945-a-queued-invite-has-its-own-retry-state-and-never-holds-back-a-servers-transactions.md))
  timed the same work with 32 and with 256 invites and required a ratio below 4. Each time was a few milliseconds and
  the best of three. On a busy machine the ratio passed 4 with correct code.
* The one on the turns of retained PDUs ([ADR-0896](0896-retained-pdus-are-retried-in-turns-of-the-domains-that-sent-them.md))
  waited up to 120 s until no server had used recovery time. Used time drains at a sixtieth of real time, so one
  recovery that took more than 2 s made the wait fail.

How does a scenario prove what work costs, or in what order it is done, on a machine of any speed?

## Considered Options

* Allow a larger ratio and a longer wait
* Measure the processor time of the thread, not the time that passes
* Count the work, and set the state that depends on time

## Decision Outcome

Chosen option: "Count the work, and set the state that depends on time", because the result is then the same on every
machine.

* A scenario about cost counts what made the cost. The reading of a large JSON document can be counted with no change to
  production code: fill the parse memory with `merovingian::tests::take_free_parse_memory`, and each read of a document
  that costs more than `core::unmetered_parse_cost` adds one to `core::ParseMemoryGate::refusals_on_this_thread()`.
  The scenario first reads one such document itself and requires that the count grows. The counter belongs to its
  thread, so this works only for code that runs on the scenario's own thread.
* A scenario about order sets the state that time would change. It does not wait for time to change it.

Rejected:

* **A larger ratio and a longer wait.** No bound is right for every machine, and a large one no longer finds the fault.
* **Processor time.** It leaves out the time other processes run, but not what they do to the caches and the clock speed.
  Times of a few milliseconds still vary.

### Positive Consequences

* Both scenarios pass or fail for the same reason on every platform.

### Negative Consequences

* The withdrawal scenario finds only the fault it names, a queued body that is read again. It no longer finds another
  cause of a cost that grows with the invites.

## Links

* Related [ADR-0851](0851-a-scenario-that-races-a-password-hash-pauses-the-hash-instead-of-timing-it.md)
* Related [ADR-0910](0910-the-process-parses-costly-documents-only-while-it-has-memory-for-them.md)
