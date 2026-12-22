# Registration tokens are minted by an administrator, expire within 48 hours and live in the database

* Status: accepted; amended by [ADR-0891](0891-the-retired-registration-token-file-key-is-ignored-and-announced.md) and [ADR-0893](0893-a-mint-purges-only-expired-registration-tokens.md) (2026-12-22)
* Deciders: James Chapman
* Date: 2026-12-21

Technical Story: CASA gap G1 (CASA v2.1.1 1.1.2, ASVS 4.0.3 2.3.1).

## Context and Problem Statement

Up to 1.1.3 a registration token was one secret in a file, named by `security.registration.token_file`. The packages
wrote it at install time with `openssl rand -base64 48`. The server kept only its Argon2id hash. The token never
expired and had no use limit, so it became a long-term shared secret. CASA 1.1.2 (ASVS 2.3.1) requires an initial
password or activation code to expire within 48 hours (24 hours recommended) and not to become a long-term secret.
The `openssl` output also has `+`, `/` and `=`, which are outside the opaque-identifier grammar that Matrix v1.19
gives registration tokens.

How must registration tokens be made, stored, limited and checked so that each one expires?

## Decision Drivers

* Every token expires within 48 hours (CASA 1.1.2). An optional use limit follows the Matrix model of a token.
* No long-term secret on disk, and no switch that turns the expiry off.
* A token is a secret: the server keeps no plaintext and logs no token or hash.
* The use count must hold across a restart and must not let two concurrent registrations spend one last use twice.
* An existing install must not keep a never-expiring token silently after the upgrade.

## Considered Options

* Tokens in the database, minted through an operator route (chosen)
* Keep the token file, and judge expiry from the file's modification time
* Both: database tokens and a token file that expires 48 hours after its modification time

## Decision Outcome

Chosen option: "Tokens in the database, minted through an operator route", because it is the only option that gives
an expiry the server controls, a durable use limit and no secret on disk.

The rules the code depends on:

1. **Minting.** `POST /_merovingian/admin/registration_tokens` (server administrators only, like every
   `/_merovingian/admin/` route, ADR-0504; served only on the admin listener and only to a session with a live
   second-factor step-up, ADR-0887) draws 32 random bytes and returns them once as URL-safe base64 without
   padding (43 characters, inside the spec grammar). The body may set `lifetime_ms` (60 000 to 172 800 000, default
   86 400 000) and `uses_allowed` (0 for no limit, up to 100 000). There is no "never expires" value and no config key
   that widens the 48-hour cap. `GET` lists tokens without the token or its hash; `DELETE …/{tokenId}` revokes one.
   Mint and revoke each write a durable audit row in the same transaction as the change.
2. **Storage.** Migration 007 adds `registration_tokens`. The server stores a keyed BLAKE2b hash under the v4 token
   key (the same master-key-derived key as access tokens, with its own domain label), not Argon2id. A 256-bit token
   that the server makes cannot be guessed offline, so a slow hash adds only admission load: the old file token's
   Argon2id ran on every `/validity` request. Lookup goes through a digest index, and every candidate is confirmed
   with `crypto::constant_time_equal` (src/auth/AGENTS.md rule 3).
3. **Limits.** At most 1024 live tokens. A mint deletes every dead token (expired or used up) in the same transaction
   and is refused with 409 at the cap; it never evicts a live token. Amended by ADR-0893: a mint deletes only expired
   tokens, and the cap counts every unexpired token, used up or not.
4. **Use counting.** Registration claims one use before it creates the account, under `runtime.mutex`, and commits
   the new count before it continues. If the account is not created, the use is given back. A failed give-back
   leaves the use counted, which errs towards fewer registrations. `/validity` spends no use.
5. **Upgrade.** `security.registration.token_file` is a startup error with a message that names the admin route.
   Amended by [ADR-0891](0891-the-retired-registration-token-file-key-is-ignored-and-announced.md): the key is
   accepted and ignored, and announced at CRITICAL on every start.
   The packages write no token any more, and print a notice when a token file from an older package is left.
6. **Tests.** `RegistrationSecurityConfig::test_seed_token` is set only by test code (`enable_token_registration` in
   `tests/support/RegistrationToken.hpp`). The config parser has no key for it. `start_runtime` stores it as an
   ordinary token (24 hours, no use limit) when it is set, so the many flows that register an account need not mint
   one first. The seed has no "never expires" exception: a test that moves the token clock past 24 hours sees it
   expire.

### Positive Consequences

* CASA 1.1.2 is Met: no token outlives 48 hours.
* An operator can limit a token to one or a few accounts, list tokens and revoke one.
* `/validity` and registration no longer queue for an Argon2id slot to check a token.
* Each token is in the spec's grammar.

### Negative Consequences

* An install that relied on the token file must change its config before the server starts again. The release notes
  and the startup error say how.
* A new registration needs an administrator account first. The first administrator comes from
  `merovingian-server --bootstrap-admin`, as before.
* The token-key derivation needs the master key; a server without one cannot mint (it cannot issue access tokens
  either).

## Pros and Cons of the Options

### Tokens in the database, minted through an operator route

* Good, because the server sets the expiry and the use count holds across restarts.
* Good, because it matches the Matrix model of a registration token (expiry and use limit).
* Bad, because it needs a migration, routes and an upgrade step for existing installs.

### Keep the token file, and judge expiry from the file's modification time

* Good, because it is a small change and keeps the package flow.
* Bad, because `touch` renews the token, so the lifetime depends on file metadata that anyone with write access sets.
* Bad, because a use limit would need a durable counter, which is a database table anyway.
* Bad, because the token stays a shared secret on disk for its whole window.

### Both

* Good, because a fresh package install could register the first user without an administrator.
* Bad, because there are two token sources to keep, test and document, and the file keeps the weaknesses above.

### Test seed alternatives (rejected)

* Mint a token in every test that registers: about 200 flows would change for no gain in coverage of the token code,
  which has its own flow tests.
* A link-time seam or a memory-only token: a second code path that production never runs, so the tests would not
  prove the stored-token path.

## Links

* Refines [ADR-0879](0879-casa-is-the-security-minimum-and-the-pr-author-checks-every-change-against-it.md)
* Supersedes in part [ADR-0090](0090-bound-argon2id-work-with-admission.md): registration tokens are no longer
  verified with Argon2id, so token checks take no admission slot
* Supersedes in part [ADR-0814](0814-the-registration-page-applies-the-legacy-registration-settings.md): its
  `token_file` setting is retired
* Follows the operator-route table of [ADR-0504](0504-the-operator-route-table-is-the-only-list-of-operator-routes.md)
