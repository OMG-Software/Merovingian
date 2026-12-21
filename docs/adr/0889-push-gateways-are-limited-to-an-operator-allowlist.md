# Push gateways are limited to an operator allowlist of host names

* Status: accepted
* Deciders: the project owner
* Date: 2026-12-21

Technical Story: gap G8 in [CASA requirements](../casa-requirements.md#gaps) (CASA v2.1.1 requirement 7.1.2).

## Context and Problem Statement

CASA 7.1.2 asks a webhook provider to make sure, before it delivers, that the subscriber controls the callback
address. The CASA test guide names a challenge-response, or an equivalent control. Merovingian is a webhook provider
for push gateways: a user's client registers a pusher with any `https` URL whose path is `/_matrix/push/v1/notify`
(`POST /pushers/set`), and the server sends that URL a `POST` for each notification. The Matrix Push Gateway API
(v1.19) defines no handshake, so a gateway cannot show that it wants this server's notifications. The existing
controls (https only, the fixed path, the SSRF filter of ADR-0231, per-user caps, the circuit breaker, push off by
default) limit where a request can go and how many go. They do not stop a user from pointing the server at a public
host that never asked for its traffic. How should the server meet 7.1.2 when the Matrix specification gives it no way
to ask the gateway?

## Decision Drivers

* CASA 7.1.2 must be met, or recorded as an owner decision, under [the CASA minimum](../casa-requirements.md#the-casa-minimum).
* Push must keep working with the gateways that real clients use. They do not answer a challenge.
* The refusal must be one the Matrix specification allows: `POST /pushers/set` answers `400` when "one or more of the
  pusher values were invalid".
* The SSRF controls of 5.1.5 and 7.3.1 must not weaken.

## Considered Options

1. An operator allowlist of push gateway host names, checked at `POST /pushers/set` and again before each delivery.
2. A challenge to the gateway before the first delivery to it, beyond the Matrix specification.
3. Record 7.1.2 as an exception the owner accepts and signs.

## Decision Outcome

Chosen option: 1, the operator allowlist, chosen by the owner. The operator vouches for each gateway host, and this is
the equivalent control that 7.1.2 allows. The owner chose `matrix.org` as the default list. `matrix.org` is the
default gateway of Element X on iOS and on Android with Firebase
(`https://matrix.org/_matrix/push/v1/notify`), so a server that turns on push works with those clients without more
configuration.

The rules this decision gives future code:

* `server.push.allowed_gateway_hosts` (`config::PushConfig::allowed_gateway_hosts`) is the only list. Each entry is a
  lowercase DNS host name: no scheme, port, path, wildcard, trailing dot or bracketed address, and a last label that
  starts with a letter, so no IPv4 literal in any form a resolver reads (`127.0.0.1`, `127.1`, `2130706433`,
  `0x7f.0.0.1`) is taken for a name. There are at most 64 entries and no entry is repeated. `validate()` refuses an
  entry that breaks these rules and never repairs it. An empty list refuses every `http` pusher. The key needs a
  restart, like every `server.push.*` key, and `build_reload_plan` reports a change to it.
* `push::push_gateway_host_is_allowed` is the only comparison. It takes the URL's host, case-folds it, removes one
  trailing dot, and compares it exactly with each entry. It does not compare the port. A subdomain, a parent domain,
  user information and an IP literal do not match. Do not add wildcard or suffix matching: a listed parent domain
  would then admit every host below it, including hosts that someone else controls.
* `POST /pushers/set` refuses an `http` pusher whose host is not listed with `400 M_INVALID_PARAM`, after the body is
  parsed and before the pusher cap or any write. The message names the value and never the list. A deletion
  (`kind: null`) is never refused, so a user can always remove a pusher whose host has left the list.
* Delivery checks the list again, for a pusher stored before its host was taken off the list, at three places:
  `dispatch_push_deliveries` leaves such a pusher out of its recipient's batch before admission, so it holds no
  delivery slot and its host takes no part in `PushBatchAdmission` (ADR-0634); `attempt_push_delivery` checks before
  the circuit breaker, so an open circuit never queues it for a retry; and `PushGatewayClient::notify` checks after the
  `enabled` gate and the URL parse, before the in-flight limiter or any lookup, returning `gateway_not_allowed` with
  `error` set to `invalid_url` (not retried, not counted against the host's circuit). The first two log
  `push.delivery.gateway_not_allowed` at warning level. The pusher is kept, so it delivers again if the operator lists
  the host again.
* The allowlist comes before the SSRF filter and never replaces it. A listed host still resolves through
  `lookup_addresses_filtered`, so listing a host never opens a private, loopback or link-local address. A test that
  proves the SSRF filter lists its host first, or it would prove only the allowlist.

### Positive Consequences

* CASA 7.1.2 is met, and G8 is closed.
* A user can no longer make the server send traffic to a public host that the operator has not chosen.
* The refusal is the specification's own `400`, so clients handle it as any invalid pusher.

### Negative Consequences

* A client whose gateway is not listed cannot register a pusher. Element X with UnifiedPush defaults to
  `matrix.gateway.unifiedpush.org`, and a UnifiedPush distributor such as ntfy can name its own server. The operator
  must list each of those gateways. The user manual and the example configuration say so.
* Behaviour changes on upgrade: a pusher for a host other than `matrix.org` is refused, and one already stored is not
  sent to, until the operator lists its host. The check applies whether or not push is enabled, so the stored pushers
  always obey the list.
* The control trusts the operator's list, not the gateway: a listed gateway still gets the pushkey a user chose. That
  is how Matrix push works, and the [threat model](../threat-model.md) records it.

## Pros and Cons of the Options

### 1. Operator allowlist

* Good, because it works with every existing gateway, and the gateway is unchanged.
* Good, because the refusal is a `400` that the specification allows.
* Bad, because the operator must keep the list current for the clients that their users run.

### 2. Challenge before the first delivery

* Good, because the gateway itself would prove that it wants the traffic, as the CASA test guide describes.
* Bad, because no Matrix push gateway (Sygnal, the UnifiedPush gateways, ntfy) answers such a challenge, so push
  would stop working for every client.
* Bad, because it adds behaviour that the Matrix specification does not define, and the server would need to store
  the state of each challenge.

### 3. Owner-signed exception

* Good, because it changes no code and no behaviour.
* Bad, because 7.1.2 would stay unmet, and the row would stay a Gap or an owner decision under the CASA minimum. A
  control that works with today's gateways exists.

## Links

* Closes [G8](../casa-requirements.md#gaps); relates to [ADR-0879](0879-casa-is-the-security-minimum-and-the-pr-author-checks-every-change-against-it.md)
* Builds on [ADR-0231](0231-federation-may-reach-operator-named-private-networks-and-nothing-else.md) (the private-range opt-in never applies to push gateways)
