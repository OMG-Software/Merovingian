# A decision on a remote file holds for every spelling of the server it names

* Status: accepted; amends [ADR-0115](0115-canonicalise-media-server-name-comparisons.md) (which names are one server) and [ADR-0974](0974-an-administrators-decision-on-a-remote-file-is-a-policy-rule-and-not-the-state-of-a-copy.md) (the server name in the rule)
* Deciders: James Chapman
* Date: 2026-12-25

Technical Story: review of the fix for security audit run-1, a blocked remote file served under another port or a dot

## Context and Problem Statement

An administrator's decision on a remote file is stored for the canonical name of its server. That name was in lower case
and without `:8448`. The server contacted for `peer.example.org` is also the one contacted for `peer.example.org:08448`,
`peer.example.org.` and, if it is an address, for `010.0.0.1` or another form of an IPv6 literal. Any local user could
ask for a blocked file under one of these and got it. Which names are one server?

## Decision Drivers

* A user chooses the spelling in the request, so the decision cannot depend on it.
* Two names that lead to different servers stay two names (ADR-0115).
* A decision that is already stored stays in force.

## Considered Options

1. Give each server one canonical name, made the way this server reads a name when it contacts it.
2. Refuse each spelling that is not canonical. The grammar of the specification allows a port with leading zeros, a
   dot at the end and every form of an IPv6 address. A server that uses one could not be asked for its files.
3. Compare the addresses that the names resolve to. It needs the network for each request, and hosting providers serve
   many servers from one address.

## Decision Outcome

Chosen option: 1, in `canonical_media_server_name`:

* The name is in lower case. The port is a number, so leading zeros go, and 8448 goes as before.
* One dot at the end of the host goes: it is the root of the DNS and names the same host.
* A host that the resolver reads as an IPv4 address (`inet_aton`: fewer than four parts, octal, hexadecimal) becomes the
  usual four numbers. `010` is octal, so it is eight, although a person may read ten: the address is the
  one that is contacted.
* An IPv6 literal becomes the text that `inet_ntop` writes, and one that only wraps an IPv4 address becomes that.

A name that the grammar does not allow is kept as it is. `server_name_is_valid` refuses to contact it, so nothing is
served under it.

At the start, main gives each stored rule the canonical name, before it looks for decisions of versions before ADR-0974.
When two rules become one, a removal wins over a quarantine. The new rule is stored before the old one is deleted. An
administrator deletes a rule under the name that the list of rules shows.

The same function says whether a name is this server's own, so its media is served under each of these spellings too.

### Positive Consequences

* No spelling of a server name gives a blocked file.

### Negative Consequences

* Another name of the same server, such as the host that its `/.well-known` names, is still another server. It can
  offer the same bytes, as it can under a new media ID.
* The cache of remote files is by the name as written, so one file can be cached once for each spelling.
