# Cleartext application-service hosts stay, for local backends only, and are logged at CRITICAL

* Status: accepted
* Date: 2026-12-21

Technical Story: CASA v2.1.1 gap G4 (requirements 4.1.1 and 7.1.1), recorded by
[ADR-0879](0879-casa-is-the-security-minimum-and-the-pr-author-checks-every-change-against-it.md). Refines
[ADR-0515](0515-appservice-cleartext-http-only-to-loopback-literals-or-listed-hosts.md).

## Context and Problem Statement

ADR-0515 lets an application-service registration `url` use plain `http` to a loopback IP literal, or to a host the
operator lists in `appservice.allow_cleartext_hosts`. The homeserver sends the registration's `hs_token` in every
request, so a listed host receives it, and the room events, in cleartext. CASA 7.1.1 asks for webhooks over HTTPS with
TLS 1.2 or later only, and the project asks for TLS 1.3 (ADR-0880). CASA 4.1.1 asks for TLS on every connection, but
exempts a justified connection to a local backend. Complement's image needs `host.docker.internal` and `localhost`
listed (ADR-0750). Does the setting stay?

## Decision Drivers

* The `hs_token` and room events must not cross a network the operator does not control in cleartext.
* A bridge beside the homeserver, on loopback or in a container on the same host, is the common deployment and has
  no certificate to offer.
* The rule must stay decidable from the URL text, without DNS at request time (ADR-0515).
* The CASA minimum forbids widening a switch without the owner's agreement (ADR-0879), and ADR-0880 left this
  switch for the owner to decide when G4 was fixed.

## Considered Options

* Remove `appservice.allow_cleartext_hosts`: plain `http` only to a loopback IP literal.
* Keep it for local backends only, document that limit, and log every listed host at CRITICAL on every start.
* Keep it unchanged and record the risk.

## Decision Outcome

Chosen option: "keep it for local backends only, document that limit, and log every listed host at CRITICAL on
every start", decided by the owner, because the setting then serves only what the CASA 4.1.1 local-backend exemption
covers, and an operator who lists a host is reminded of it at every start.

* A host may be listed only when the connection to it never leaves the machine or a private network the operator
  controls: a container host alias such as `host.docker.internal`, a container on the same host's bridge network, or
  `localhost`. A bridge on another machine, or reached over a shared or public network, uses `https`. The user manual,
  the example configurations and `src/appservice/AGENTS.md` say so.
* `start_runtime` logs `appservice.cleartext_host_allowed` at CRITICAL, with the host, once for each entry of the
  list on every start of the main process (the federation worker loads no registrations, ADR-0296). The loopback IP
  literals need no entry and are not logged.
* The rule itself is ADR-0515's, unchanged: the registration and the client both refuse plain `http` to any other
  host, and `https` connections take the TLS 1.3 floor of [ADR-0880](0880-tls-1-3-is-the-minimum-on-every-connection.md).
* `docs/casa-requirements.md` rows 4.1.1 and 7.1.1 name this as the owner's recorded exemption. An application
  service is an operator-configured backend, not a subscriber that registers its own callback, so 7.1.1's HTTPS rule
  is met for every webhook a user or remote party can choose (push gateways are `https` only), and the operator's
  local backends fall under the 4.1.1 exemption.

### Positive Consequences

* Existing deployments with a bridge in a local container keep working, and Complement still runs.
* A listed host is visible in the log at every start, not only in the configuration file.

### Negative Consequences

* "Local only" is a documented limit, not a check: the server cannot tell from a host name whether the route to it
  leaves the machine without DNS at request time, which ADR-0515 rejected. An operator who lists a remote host still
  sends it the `hs_token` in cleartext; the CRITICAL line is the control.
* A strict reading of CASA 7.1.1 would count application-service transactions as webhooks with no exemption. This
  decision relies on the 4.1.1 local-backend exemption instead; an assessor may disagree.

## Pros and Cons of the Options

### Remove the setting

* Good, because 7.1.1 then holds with no exemption.
* Bad, because a bridge in another container on the same host, and Complement, stop working, and the operator must
  terminate TLS for a connection that never leaves the machine.

### Keep it unchanged and record the risk

* Good, because nothing changes for anyone.
* Bad, because nothing reminds the operator, and nothing states that the setting is for local backends only.

## Links

* Refines [ADR-0515](0515-appservice-cleartext-http-only-to-loopback-literals-or-listed-hosts.md)
* Related: [ADR-0750](0750-complements-image-also-lists-localhost-as-a-cleartext-appservice-host.md)
* Related: [ADR-0880](0880-tls-1-3-is-the-minimum-on-every-connection.md)
