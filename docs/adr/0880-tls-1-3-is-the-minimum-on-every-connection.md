# TLS 1.3 is the minimum on every connection

* Status: accepted; enforced in code by [ADR-0882](0882-the-tls-1-3-floor-is-pinned-in-code-and-tls-1-3-suites-are-the-librarys.md)
* Date: 2026-12-21

Technical Story: the owner set TLS 1.3 as the minimum, above the TLS 1.2 that CASA v2.1.1 (requirement 4.1.1) and
NIST SP 800-52r2 still allow. See [ADR-0879](0879-casa-is-the-security-minimum-and-the-pr-author-checks-every-change-against-it.md):
a project rule that goes beyond CASA is binding and may not be loosened without the owner.

## Context and Problem Statement

The listener requires TLS 1.2 with forward-secret AEAD ciphers. SMTP pins TLS 1.2. The shared outbound client (used
for federation, push gateways, identity servers, application services, LiveKit and URL previews) sets no floor, so
it takes whatever libcurl and OpenSSL allow. Remote PostgreSQL requires `verify-full` but sets no protocol floor.
Which TLS version should the project require, and where?

## Decision Drivers

* TLS 1.3 removes static RSA and finite-field key exchange, renegotiation, compression, CBC and the other legacy
  suites behind TLS 1.2's downgrade and padding attacks. It also encrypts the certificate, and its suite list is
  short enough that a configuration mistake cannot let a weak suite in.
* One rule for every connection is simple to review. A per-connection or per-host exception would be exactly the
  downgrade the rule prevents.
* Interoperability: a peer that offers only TLS 1.2 is refused.

## Considered Options

1. TLS 1.3 on every connection, inbound and outbound, with no setting that lowers it.
2. Keep TLS 1.2 with AEAD suites only (meets CASA 4.1.1).
3. TLS 1.3 inbound only, and TLS 1.2 outbound for interoperability.
4. TLS 1.3 by default, with an operator setting that allows TLS 1.2 for named hosts.

## Decision Outcome

Chosen option: 1, because the owner chose it, and because it exceeds the minimum with a single rule that has no
exception to erode.

* The rule covers the client and federation listeners, the shared outbound client, SMTP and remote PostgreSQL.
  It sets the version of every connection that uses TLS, and neither adds nor removes a cleartext path. The
  cleartext paths are separate rules and stay as they are, each local or carrying no credential except the
  allowlist: loopback listeners that declare `reverse_proxy`; SMTP to a loopback IP literal when
  `server.email.require_tls` is false (ADR-0220); application services at a loopback IP literal or on the hosts in
  `appservice.allow_cleartext_hosts` (ADR-0515); LiveKit's room service at a loopback IP literal (ADR-0830); `http`
  URL previews (ADR-0213); and PostgreSQL on a local socket or loopback address. The allowlist is a switch that
  loosens a control; the owner decides whether it stays when G4 is fixed, and until then none of these may be
  widened. `docs/security-coding-rules.md` keeps the list.
* The reverse-proxy examples in the user manual accept TLS 1.3 only, since the proxy terminates public TLS.
* The code does not enforce this yet: the listener and SMTP accept TLS 1.2, and the outbound client and remote
  PostgreSQL set no floor. That is CASA gap G4 in `docs/casa-requirements.md`, and it is fixed before feature work.
  Until it closes, no change may lower any connection's floor or add a TLS connection without one.
* Option 2 was rejected: TLS 1.2 with this cipher list is not broken, but it keeps a larger surface and a
  configuration that can drift. Option 3 leaves the connections that carry signed federation traffic and
  credentials (`hs_token`, the SMTP password) on the older protocol. Option 4 is a loosening switch, which the CASA
  minimum forbids adding.

### Negative Consequences

* Federation with a server, or through a proxy, that offers only TLS 1.2 fails, and so does push to a TLS 1.2-only
  gateway. The same goes for an identity server, application service, SMTP relay or PostgreSQL server that offers
  only TLS 1.2. Operators must be told before upgrading, in the release notes of the version that enforces it.
* Clients without TLS 1.3 support (for example Android before version 10) cannot connect through a proxy configured
  as the examples show.

## Links

* Refines [ADR-0879](0879-casa-is-the-security-minimum-and-the-pr-author-checks-every-change-against-it.md)
* Related: [ADR-0220](0220-smtp-goes-through-libcurl-with-tls-required-except-to-a-loopback-literal.md) for SMTP's TLS requirement
* Related: [ADR-0515](0515-appservice-cleartext-http-only-to-loopback-literals-or-listed-hosts.md) for the application-service cleartext hosts
* Related: [ADR-0213](0213-url-previews-fetch-through-one-ssrf-gate.md) and [ADR-0830](0830-every-call-to-livekit-goes-to-the-configured-address-with-a-token-of-its-own.md) for the URL-preview and LiveKit cleartext paths
