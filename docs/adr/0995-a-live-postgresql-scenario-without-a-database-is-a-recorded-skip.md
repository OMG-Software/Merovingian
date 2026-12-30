# A live PostgreSQL scenario without a database is a recorded skip

* Status: accepted
* Deciders: James Chapman
* Date: 2026-12-30

Technical Story: review thread on OMG-Software/Merovingian#626 (`tests/integration/test_admin_second_factor_flow.cpp`)

## Context and Problem Statement

A `[postgresql]` integration scenario needs `MEROVINGIAN_TEST_POSTGRESQL_URI`. Without it, each one called
`SUCCEED("skipped: ...")` and returned, and one asserted only that the variable was empty. Catch2 counts both as a
pass. The skip gate ([ADR-0546](0546-ci-fails-on-a-catch2-skip-its-job-does-not-list.md)) reads only recorded skips, so
a CI job that lost its database, or the variable, stayed green with none of these scenarios run. How does such a job
fail, while the many jobs and developers without PostgreSQL still pass?

## Considered Options

* Keep `SUCCEED` and return.
* Fail when the variable is not set.
* Leave the `[postgresql]` scenarios out of the runs that have no database.
* Record a `SKIP` through one shared helper, and list the skips for each job without a database.

## Decision Outcome

Chosen option: the fourth.

* `tests/integration/LivePostgresql.hpp` is the only file that reads the live PostgreSQL variables.
  `live_postgresql_uri()` skips the scenario when the URI is not set or is empty, so its caller always has one.
* The `no-postgresql` group of `tests/expected_skips.json` names every scenario that takes the URI. Every job without a
  database names the group. `coverage` and `postgres-integration` have a database and do not.
* The entries accept only the message for the missing URI. A missing role variable is a different message that no job
  lists, so a job with a database and no role fails too.
* `integration-tests-postgresql` passes `--allow-running-no-tests`, as `integration-tests-serial` does
  ([ADR-0951](0951-the-binary-start-up-scenario-skips-only-for-a-control-the-runner-may-lack-and-reads-the-plan-decision.md)):
  Catch2 exits 4 when every test it selects skips. Two `[postgresql]` scenarios reach no database and pass anywhere, so
  this does not happen today, but the suite must not depend on them. `integration-shard-coverage` still fails a filter
  that selects nothing.
* `expected-skips-tooling` reads the test sources and the workflows, and fails on a scenario that goes round the
  helper, on a group that does not match the scenarios, and on a job whose list does not match whether its workflow sets
  the URI.

Rules for future changes:

* Do not add the group to a job that has a database to make it green. Repair the database.
* Do not read the variables outside the helper, also not for a scenario that wants to do something else without a
  database. Write that as a scenario of its own, without the tag.

### Positive Consequences

* A job that loses its database fails and names each scenario that did not run.
* A run without a database says how many scenarios it skipped.

### Negative Consequences

* A new live scenario needs an entry in `tests/expected_skips.json`. The tooling test fails until it has one.
* The gate prints the helper's source line for each of these skips, not the scenario's. It also prints the scenario's name.
* The gate runs only in CI. A local run without a database still passes, and shows the skips in Catch2's totals.

## Pros and Cons of the Options

### Keep `SUCCEED` and return

* Good, because it needs no list.
* Bad, because a job cannot tell a scenario that ran from one that did not.

### Fail when the variable is not set

* Good, because nothing is hidden.
* Bad, because every developer and every job without PostgreSQL would fail.

### Leave the scenarios out of the runs that have no database

* Good, because it needs no list.
* Bad, because the choice would need the same variable, so a job that lost it would leave the scenarios out and pass.

## Links

* Uses [ADR-0546](0546-ci-fails-on-a-catch2-skip-its-job-does-not-list.md)
* Refines [ADR-0511](0511-a-commit-runs-each-workflow-once.md): the tag still selects what `postgres-integration` runs
