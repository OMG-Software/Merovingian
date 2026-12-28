# No ranges feature that GCC 12's standard library lacks

* Status: accepted
* Date: 2026-12-28

Technical Story: `netbsd-build-and-test` failed on every push to `main` from PR #608 on, and the NetBSD package job
from PR #625 on.

## Context and Problem Statement

NetBSD 11 builds with clang 21 against the libstdc++ of its base system, which is GCC 12's. That library has the C++20
ranges, and none of the C++23 additions we tried: `std::ranges::contains`, `find_last`, `fold_left`, `starts_with`,
`to`, `std::views::zip`, `enumerate`, `chunk` and others arrived in GCC 13 or later. The compiler accepts `-std=c++26`,
so only the missing name tells.

Pull requests run Ubuntu and FreeBSD only (ADR-0840), whose libraries have the additions. A test used
`std::ranges::contains` first; because the NetBSD job was red already, four source files followed unnoticed. How is
such a call kept out?

## Decision Drivers

* Every supported platform must build every target, tests included.
* A pull request must fail, not `main` afterwards.

## Considered Options

1. Use the C++20 forms, and have `scripts/reject-unsafe.sh` refuse the later ones by name.
2. A `core::contains` helper of our own.
3. Build with GCC 13 or later from pkgsrc on NetBSD.
4. Fix the call sites only.

## Decision Outcome

Chosen option: 1. `std::ranges::find(range, value) != range.end()`, `std::ranges::any_of` or, for a temporary range,
`std::ranges::count(range(), value) != 0` say the same, and an index loop replaces `zip`. The gate runs on every pull
request and in the pre-commit hook. It reads names, not meaning: it knows the listed algorithms and views, skips a line
that is only a comment, and does not see a name reached through a namespace alias. Nor does it see a C++20 name used in a
way C++23 first allowed, such as a ranges algorithm that writes to a `std::vector<bool>`: only the NetBSD job finds that.

### Positive Consequences

* The form is refused before it merges, on any compiler.

### Negative Consequences

* The list is kept by hand. When NetBSD's base library has the additions, supersede this record and drop the rule.

## Pros and Cons of the Options

### 2. A `core::contains` helper

* Bad, because it covers one algorithm, and ADR-0870's check for bare literals would have to learn its name.

### 3. A newer GCC from pkgsrc

* Bad, because the package would then need that library at run time instead of the one NetBSD ships and patches.

### 4. Fix the call sites only

* Bad, because this break was the second of its kind, after `<format>` (ADR-0755).

## Links

* Relates to [ADR-0755](0755-no-std-format-the-netbsd-libc-has-no-format-header.md)
* Relates to [ADR-0840](0840-a-pull-request-runs-a-core-gate-and-the-merge-queue-runs-the-full-matrix.md)
* Relates to [ADR-0870](0870-a-ranges-algorithm-takes-a-typed-value-never-a-bare-string-literal.md)
