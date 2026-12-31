# The runtime's move operations allocate nothing

* Status: accepted
* Date: 2026-12-30

Extends [ADR-0519](0519-runtime-state-rings-use-std-list-so-moves-cannot-throw.md).

## Context and Problem Statement

`HomeserverRuntime`'s move constructor and move assignment are `noexcept`, so an exception that leaves one ends the
process. [ADR-0519](0519-runtime-state-rings-use-std-list-so-moves-cannot-throw.md) removed the `std::deque` members
whose moves allocate, but the operations still allocated: 14 times in the move constructor and once in the move
assignment, counted on libstdc++. There were four causes:

* `audit_sink_scope` was a `std::unique_ptr<LocalDatabaseScope>`, and both operations made a new scope.
* Seven `std::unique_ptr` members were not in the move constructor's list. C++ then runs the member's default
  initialiser, and theirs is `std::make_unique`. The runtime also lost what the source held, although the comments on
  several of these members say that a move keeps it.
* `livekit_webhook_seen_ids` was a `std::deque` and was not moved, so a move forgot which webhooks were seen.
* `inbound_to_device_window` holds a `std::deque` and is not moved. Under libstdc++, a `std::deque` allocates even when
  it is default-constructed.

A `static_assert` on `HomeserverRuntime` finds none of these, because the compiler trusts the declared `noexcept`. How
can the operations keep their promise, and how does a later member not break it?

## Considered Options

* Allocate nothing in either operation, and count the allocations in a test
* Move the source's scope object with the runtime and point it at the new database
* Make `LocalDatabaseScope` movable
* Remove `noexcept` from the move operations

## Decision Outcome

Chosen option: "Allocate nothing in either operation, and count the allocations in a test".

* The runtime holds its `LocalDatabaseScope` by value, declared after `database`. The scope's constructor and `reset()`
  store one pointer and allocate nothing. The scope is still neither copyable nor movable: each runtime has its own
  scope, which names its own `database`. The move constructor builds the new runtime's scope, and the move assignment
  calls `reset(database)`. In both, the source's scope no longer owns the thread's audit sink, so its destructor clears
  nothing.
* The seven `std::unique_ptr` members and `livekit_webhook_seen_ids` are moved in both operations.
* `livekit_webhook_seen_ids` and `EduIdempotenceWindow::order_` are `std::list`s, as in ADR-0519.
* `HomeserverRuntime.cpp` asserts that the type of each moved member that is not a `std::unique_ptr` or a plain value
  has nothrow moves.
* `merovingian-runtime-move-tests` replaces the global `operator new` and requires zero allocations in each operation.
  It is a binary of its own because the replacement applies to a whole program. In clang's
  AddressSanitizer and ThreadSanitizer builds it counts through the sanitizer's allocation hook, because clang links
  ThreadSanitizer's own `operator new` statically and a second definition does not link.

Rules for a new member of `HomeserverRuntime`:

* If its default initialiser allocates, move it in both operations.
* Do not use a `std::deque`, directly or inside a member held by value.

### Negative Consequences

* A runtime that was moved from holds null in the seven members, as it already did in the others held by pointer. Only
  its destruction is allowed.
* `HomeserverRuntime.hpp` includes `LocalDatabaseScope.hpp`.
* An allocation of an over-aligned type is not counted. The runtime has none.

## Pros and Cons of the Options

### Move the source's scope object with the runtime

* Good, because the `std::unique_ptr` could stay.
* Bad, because the source would hold no scope while it still exists, so a default-constructed runtime and a moved-from
  one would differ in whether they guard the sink.

### Make `LocalDatabaseScope` movable

* Bad, because a moved scope still names the source's database until something calls `reset()`. A move that forgets the
  call leaves the audit sink on a database that is about to be destroyed.

### Remove `noexcept` from the move operations

* Bad, for the reasons in ADR-0519: nothing catches the exception, and a move assignment that throws part-way leaves a
  half-moved runtime.
