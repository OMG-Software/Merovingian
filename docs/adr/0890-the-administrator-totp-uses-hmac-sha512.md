# The administrator TOTP uses HMAC-SHA512

* Status: accepted
* Deciders: the project owner
* Date: 2026-12-22

Technical Story: a review finding on OMG-Software/Merovingian#614 against
[ADR-0887](0887-administrator-authority-needs-a-totp-step-up-and-the-operator-routes-a-private-listener.md) rule 3.
Amends ADR-0887.

## Context and Problem Statement

ADR-0887 made the administrator second factor RFC 6238 TOTP with HMAC-SHA256. The review of #614 applied a
cryptography policy that asks for SHA-384 or stronger in a new HMAC or KDF use, unless interoperability or measured
performance justifies a weaker choice. No such reason was recorded: the claim that more authenticator apps accept
SHA-256 than SHA-512 could not be verified. RFC 6238 allows HMAC-SHA1, HMAC-SHA256 and HMAC-SHA512, and the code
had not been released yet, so no administrator had enrolled. Which HMAC should the TOTP use?

## Decision Drivers

* No new use of SHA-1 (ADR-0480).
* The hash should meet the stronger review policy without a recorded exception.
* The change must not break an enrolment that exists. None exists: ADR-0887 has not been in a release.
* The administrator's authenticator app must be able to make the codes.

## Considered Options

* Keep HMAC-SHA256 and record an interoperability reason in ADR-0887.
* Move to HMAC-SHA512.

## Decision Outcome

Chosen option: "move to HMAC-SHA512", decided by the owner, because no interoperability reason for SHA-256 could be
shown, and moving now costs no re-enrolment.

* `totp_code` (`src/crypto/Totp.cpp`) uses libsodium's `crypto_auth_hmacsha512`. Dynamic truncation (RFC 4226
  section 5.3) is unchanged: the offset comes from the low nibble of the last byte of the 64-byte MAC.
* The enrolment URI says `algorithm=SHA512`.
* The secret stays 32 random bytes (256 bits), above RFC 4226's 160-bit recommendation. Six digits, the 30-second
  step, the window of one step either side and the replay rule of ADR-0887 do not change.
* The unit tests check the RFC 6238 Appendix B HMAC-SHA512 test vectors, with the RFC's 64-byte seed.

### Positive Consequences

* The TOTP meets the stronger HMAC policy with no recorded exception.
* No migration: the secret format and the `admin_totp_secrets` table do not change.

### Negative Consequences

* An authenticator app that ignores the URI's `algorithm` parameter makes HMAC-SHA1 codes, which the server refuses.
  The administrator sees this at the first step-up, and the user manual says the app must support SHA-512.
