# The allocator's thresholds are fixed, so that threads do not keep the memory of large documents

* Status: accepted
* Date: 2026-12-23

Technical Story: the memory that
[ADR-0908](0908-a-parse-refuses-more-values-than-its-size-allows-and-gives-a-large-tree-back.md) gives back stayed in
the process when the thread that parsed was not the first one.

## Context and Problem Statement

`ParseMemory` calls `malloc_trim` when a large tree is gone. In glibc that gives back the whole free pages in the
middle of every arena, but the free end of the first arena only. It also joins the small freed blocks to that end, so
the end grows. The arena of any other thread gives its end back when a block of 64 KiB or more is freed in it and the
end is larger than the trim threshold. That threshold is not fixed: when a block that was mapped on its own is freed,
glibc raises it to twice its size, up to 64 MiB. One body of 16 MiB raises it to 32 MiB.

So each arena kept up to one heap of 64 MiB. The next parse in the same arena uses it again, but nothing gave it back.
There are up to eight arenas for each processor. On a host with four and glibc 2.39, this is what stayed after each of
40 threads or more had parsed one document at a time, and what the server kept after 48 transactions, with 20 s of
rest and small requests:

| What | Before | Now |
|---|---|---|
| parser, 16 MiB of text and 1.2 million values | 481 MiB | 4 MiB |
| parser, 17 MiB with 6.7 million values, twice for each arena | 1,459 MiB | 5 MiB |
| parser, 12 MiB of member events | 610 MiB | 5 MiB |
| parser, 3 MiB of text, which calls no `malloc_trim` | 198 MiB | 4 MiB |
| main process, `PUT /send` with 3 MiB and 1.5 million values | 599 MiB | 8 MiB |

The budgets of [ADR-0910](0910-the-process-parses-costly-documents-only-while-it-has-memory-for-them.md) count what is
in use. How does the rest go back?

## Decision Drivers

* What stays must not grow with the number of threads and processors to a size that matters beside those budgets.
* Ordinary requests must not become slower.
* No setting for the operator, and no change on musl and the BSDs.

## Considered Options

1. Fix both thresholds at 1 MiB when the process starts, and free one block of 96 KiB after each `malloc_trim`.
2. Fix the thresholds only.
3. Fewer arenas.

## Decision Outcome

Chosen option: 1, because each half alone leaves tens of MiB in every arena.

* `platform::fix_allocator_thresholds()` sets `M_TRIM_THRESHOLD` and `M_MMAP_THRESHOLD` to 1 MiB. Setting either one
  ends the growth of both. The server and the federation worker call it first thing in `main()`.
  `merovingian-db-migrate` and the thumbnail worker end after one job and do not.
* After `malloc_trim`, `ParseMemory` allocates and frees 96 KiB. That makes the arena of the thread that freed the
  tree look at its end. The block looks useless and is not: without it, up to 57 MiB stayed in each arena, more than
  before.
* 1 MiB is the largest client body. A buffer above it is a mapping of its own, which goes back at once and costs new
  pages each time.

### Positive Consequences

* At rest an arena keeps about 1 MiB at its end. That is at most 32 MiB for four processors and 128 MiB for sixteen,
  in each process.

### Negative Consequences

* A `PUT /send` of 3 MB with 100 EDUs takes 73 ms of processor time instead of 66. No difference was seen for a
  message (3 to 4 ms), a first `/sync` of 0.5 MB (12 ms) and a `PUT /send` of 20 KB (1 ms).
* Free memory in the middle of an arena goes back only with `malloc_trim`, so only after a large parse. A document
  below 4 MiB that needs no permit can leave up to its own cost there if something newer lives on in the arena, 2.5
  MiB in each arena for 3 MiB of text. The body of a large request can also be placed there, and it is freed after the
  tree: up to one body for each thread then stays until the next large parse in any thread. 31 MiB were seen after
  joins.
* A tree that is destroyed by another thread than the one that made it leaves the end of its arena until a block of 64
  KiB is freed there.

## Pros and Cons of the Options

### 2. The thresholds only

* Bad, because `malloc_trim` itself moves the freed memory to the end of the arena and does not look at it: 1,367 MiB
  stayed for 32 threads.

### 3. Fewer arenas

* Good, because it is one call.
* Bad, because four arenas still kept 47 to 141 MiB, and all request threads would share four locks for every
  allocation.

## Links

* Completes [ADR-0908](0908-a-parse-refuses-more-values-than-its-size-allows-and-gives-a-large-tree-back.md) and
  [ADR-0910](0910-the-process-parses-costly-documents-only-while-it-has-memory-for-them.md)
