# Memory freed under the runtime mutex goes back to the system after the unlock

* Status: accepted
* Date: 2026-12-24

Technical Story: review of the fixes for the high-severity audit findings

## Context and Problem Statement

`ParseMemory` calls `malloc_trim` when the tree of a costly document is freed (ADR-0908, ADR-0910). That walks the whole
heap and took 0.1 to 0.5 s after a 64 MiB answer. A client body of a few hundred kilobytes of small values is costly
enough. It is parsed with `runtime.mutex` held and before the access token is looked at, so such bodies could make
every other request wait for the walk, several times for one request.

## Considered Options

* Defer the walk while the thread holds `runtime.mutex`, and do it after the unlock
* Parse client bodies without the mutex
* No walk for client bodies

## Decision Outcome

Chosen option: "defer the walk", because it holds for every parse under the mutex, whoever makes it.

* `RuntimeMutex` calls `canonicaljson::defer_memory_return` after its first lock and `resume_memory_return` after its
  last unlock. `RuntimeLockRelease` unlocks through the same mutex, so the memory is back before a network call.
* Several large trees freed in one hold cost one walk.
* The largest permit of those trees stays held until the walk is done, because the process still has the memory
  (ADR-0910).

A new lock that many requests wait for, and under which JSON is parsed, needs the same two calls.

### Negative Consequences

* While the memory of one tree waits to go back, a second document of the same request asks for its own share as well,
  although it reuses that memory. A request near the budget of 896 MiB can be refused for that reason.
* The parse itself is still made under the mutex.

## Pros and Cons of the Options

### Parse client bodies without the mutex

* Good, because the parse would not hold others up either.
* Bad, because each handler parses the body again under the mutex. All of them would have to change.

### No walk for client bodies

* Bad, because each request thread would keep the memory of the largest body it has read (ADR-0911).

## Links

* Refines [ADR-0908](0908-a-parse-refuses-more-values-than-its-size-allows-and-gives-a-large-tree-back.md) and
  [ADR-0910](0910-the-process-parses-costly-documents-only-while-it-has-memory-for-them.md)
