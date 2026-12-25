# A cross-signing upload without a JSON object is refused before its approval is taken

* Status: accepted
* Deciders: James Chapman
* Date: 2026-12-22

Technical Story: security audit, an empty body to `POST /keys/device_signing/upload` read as an object after an approval

## Context and Problem Statement

[ADR-0799](0799-the-m-oauth-stage-accepts-a-polling-retry-without-a-session-and-reuses-the-user-s-live-session.md) lets an OAuth
session complete the `m.oauth` stage with no `auth` in the body, once the user has approved the reset. The handler relied on a
completed stage to mean that the body was an object. An empty body, `[]` or an object with a repeated key completed the stage,
spent the approval and was then read as an object that was not there. What is the answer to such a body, and when?

## Considered Options

* `400 M_BAD_JSON` before the stage, for a session that authenticates through OAuth
* The `401` challenge, as for a password session
* `400 M_BAD_JSON` before the stage, for every session

## Decision Outcome

Chosen option: "`400 M_BAD_JSON` before the stage, for a session that authenticates through OAuth". The approval is the user's and
works once, so a request that cannot succeed must not take it.

The password stage is unchanged: it cannot be completed without a body, and the specification says that a server "must still give a
401 response to requests with no auth data".

### Rejected: the `401` challenge

It would tell the client that the approval is missing when the user has given it, and a client that polls would do so until it
expires.

### Rejected: for every session

It would change the answer to a password client that asks for the challenge with an empty body, which the specification allows.

### Negative Consequences

* An OAuth client that asks for the challenge with an empty body gets `400`. `{}` still gets the challenge.
