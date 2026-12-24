# A mint purges only expired registration tokens

* Status: accepted
* Date: 2026-12-22

Technical Story: review of OMG-Software/Merovingian#614. Amends
[ADR-0886](0886-registration-tokens-are-minted-by-an-administrator-expire-within-48-hours-and-live-in-the-database.md)
item 3.

## Context and Problem Statement

ADR-0886 item 3 had a mint delete every dead token, expired or used up, in the transaction that stores the new one.
A registration claims its token use under `runtime.mutex`, then releases the lock for the Argon2id password hash. A
token whose last use it claimed is used up, so it is dead. If an administrator minted any token in that window, the
mint deleted the row. When the hash ended, `registration_token_use_still_holds` found no row and refused the
registration with 403, and `release_registration_token_use` could not give the use back, because the row was gone.
ADR-0886 means only a revoke or an expiry to win that race. A mint is neither. Which rows may a mint delete?

## Decision Drivers

* A registration that holds a valid use when its hash starts must not be refused because of an unrelated mint.
* The table stays bounded: its rows are held in memory and the cap is a hard limit.
* No new state that every exit path of `make_user` must keep in step.

## Considered Options

* A mint deletes only expired tokens; an unexpired token counts against the cap, used up or not.
* Keep deleting used-up tokens, but skip any token a registration is hashing with, from a set of claims in flight.
* Keep ADR-0886 item 3 and accept the refusal.

## Decision Outcome

Chosen option: "a mint deletes only expired tokens", because it needs no new state and still bounds the table.

* `store_registration_token` deletes only rows whose expiry has passed. A used-up row stays until it expires, at most
  48 hours after its creation, or until an administrator revokes it.
* The cap of 1024 counts every unexpired row, used up or not (`RegistrationTokenTable::unexpired_count`). So the
  table never holds more than 1024 rows after a mint, and a used-up token never takes the place of the one a
  registration still holds.
* The operator list shows a used-up token as not valid until it expires, as it already did between a use and the next
  mint.

### Positive Consequences

* A mint during a registration's hash no longer refuses that registration or loses its use.
* The bound on the table is a count of rows, as before.

### Negative Consequences

* An administrator who mints many one-use tokens reaches the cap sooner, as used-up tokens count until they expire.
  Revoking a used-up token frees its place.

The rejected in-flight set would have kept used-up tokens out of the cap, but every return path of `make_user`
would have had to remove its claim. A missed path would leave a row that no mint can delete.
