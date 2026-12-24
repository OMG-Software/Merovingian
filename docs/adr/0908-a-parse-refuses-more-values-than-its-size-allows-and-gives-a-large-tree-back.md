# A parse refuses more values than its size allows, and gives a large tree back

* Status: accepted
* Date: 2026-12-22

Technical Story: security audit run-1, one federated join answer made the server allocate gigabytes.

## Context and Problem Statement

The JSON parser limited the depth of a document (64) and the members of one object (65536), but not the number of its
values. Each value costs up to 56 bytes of tree and two bytes of input are enough for one, so a hostile `send_join`
answer of 64 MiB, the largest accepted, took 2.1 GB at its peak and 1.5 GB as a tree. glibc then kept the freed tree
for the thread that parsed it, so joins one after the other added up too. Three joins killed a server with 4 GiB.

How is the memory of one parse bounded without refusing anything a room may hold?

## Decision Drivers

* A valid event of 64 KiB can hold about 32,000 values, and any member of a room can send one. If a document reaches
  the limit on values before it reaches the limits on bytes, one user can make a room unjoinable, or have a
  transaction refused whole with the events of other rooms in it, which
  [ADR-0398](0398-a-number-outside-canonical-json-costs-one-pdu-not-the-transaction.md) forbids.
* No client body may be refused that was accepted before.
* musl and the BSDs must compile and need no change.

## Considered Options

1. 2^23 values, or one for each 8 bytes where that is more. The memory of several documents is bounded elsewhere.
2. One value for each 16 bytes, plus 2^19: the memory of a document follows its size.
3. A limit that each call site chooses, with no default.
4. A cap on the memory yyjson may allocate, through its allocator interface.

## Decision Outcome

Chosen option: 1, because a limit low enough to bound the memory of many documents refuses valid ones.

* `max_values_for(input_bytes)` is the limit of every parse function. A container is one value and each object key is
  one, as yyjson counts them. A document past it fails with `ParseError::too_many_values`.
* A value takes at least two bytes, so nothing up to 16 MiB can reach 2^23: no client body, no recovery answer, and no
  transaction of 50 PDUs and 100 EDUs, whatever its events hold.
* A `send_join` answer reaches the limit with 262 of the densest events there can be, if it holds nothing else. Ordinary
  events beside them count too: with 60,000 member events of 47 values, 2.8 million, 175 to 200 dense ones are enough.
  About 1,000 events of 64 KiB, or about 290 beside those 60,000, reach the byte limit.
* The limit bounds one document. How much all of them take together is
  [ADR-0910](0910-the-process-parses-costly-documents-only-while-it-has-memory-for-them.md). Do not lower this limit to
  save memory; lower what may be held at once.
* The text is counted before yyjson reads it, so a refused document costs a read of its bytes and no allocation.
  yyjson's own count is checked again before the tree is built, and decides.
* A caller may pass a lower limit. It cannot pass a higher one: that would be a switch that turns the limit off.
* yyjson reads the caller's bytes directly. It makes its own copy, so the copy the parser made first was a second one.
* `ParseResult` holds a `ParseMemory`, declared before the tree and so destroyed after it. For an input of 4 MiB or
  more, and for every document that needed leave under ADR-0910, it calls `malloc_trim` on glibc. Elsewhere it does
  nothing: the other C libraries give memory back by themselves. Below that a trim would cost more than it is worth.
  `malloc_trim` alone gives back only a part of the tree for any thread but the first;
  [ADR-0911](0911-the-allocator-s-thresholds-are-fixed-so-that-threads-do-not-keep-the-memory-of-large-documents.md) does
  the rest.
* A thread that holds `runtime.mutex` does this after the unlock
  ([ADR-0944](0944-memory-freed-under-the-runtime-mutex-goes-back-to-the-system-after-the-unlock.md)).
* Whoever moves the tree out of a `ParseResult` keeps the `ParseMemory` alive for as long.

### Positive Consequences

* Every room that fits `join_response_max_size` can be joined, unless its answer holds more than 8 million values.

### Negative Consequences

* A dense document still takes up to about 40 times its size at the peak (16 MiB: 540 MiB).
* A `send_join` answer with many dense events is refused although the byte limit would accept it: about 200 events of 64
  KiB in a room of 60,000 members, 262 in a small one. A user who may write that much state can make a room
  unjoinable. The byte limit gives the same user the same with about 290 and 1,000 events, so this limit makes it
  easier, by a factor of 1.5 to 4, but does not make it possible.
* `malloc_trim` walks every arena of the process and locks each in turn. It took 0.1 to 0.5 s after a 64 MiB answer.

## Pros and Cons of the Options

### 2. One value for each 16 bytes

* Good, because it bounds small and large documents alike, at about six times their size, and ordinary member events
  (17 bytes for each value) fit.
* Bad, because an event of 64 KiB may hold eight times as many. 19 such events made a `send_join` answer of 1.2 MB
  and a transaction of 50 events fail. This was the first version of this decision and was never released.

### 3. Each call site chooses

* Bad, because there are about 200 calls, and one that is forgotten has no limit.

### 4. An allocator with a cap

* Good, because it bounds yyjson's memory exactly.
* Bad, because the second tree is the larger part, and its size depends on the number of values, which has to be
  counted anyway.

## Links

* Builds on [ADR-0398](0398-a-number-outside-canonical-json-costs-one-pdu-not-the-transaction.md) for the parse functions it covers
* Together with [ADR-0910](0910-the-process-parses-costly-documents-only-while-it-has-memory-for-them.md)
