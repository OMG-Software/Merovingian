# A key query answers each named device once

* Status: accepted
* Deciders: James Chapman
* Date: 2026-12-22

Technical Story: security audit, a device ID repeated in `POST /keys/query` multiplied the answer

## Context and Problem Statement

`POST /keys/query` takes a list of device IDs for each user. The handler built one key document for each entry of the list, so
an ID repeated 10,000 times (the entry cap of [ADR-0671](0671-a-client-key-query-reads-device-keys-through-the-index-under-the-federation-entry-cap.md))
gave 10,000 copies of a document of up to 16 KiB, built under `runtime.mutex`, and each copy also scanned every device of the
server for its display name. The entry cap counts what the request names, not what it produces. The answer then failed to
serialise, because the object held one key many times. What should a repeated ID do?

## Considered Options

* Take each distinct device ID once, for a local user and in the request to another server
* Refuse a list with a repeat
* A lower entry cap
* Cap the bytes of the answer

## Decision Outcome

Chosen option: "Take each distinct device ID once". The answer is an object keyed by device ID, so a repeat can add nothing to
it. The handler keeps a hashed set of the IDs it has read for each user; the same set is applied before the IDs go to a peer, so
this server does not pass the multiplication on. Display names come from the per-request `federation::DeviceDisplayNames` and
not from a search of `ClientServerRuntime::devices`; `normalize_device_key_object_for_client` takes the name as an argument so
that it cannot search again.

### Rejected: refuse a list with a repeat

The specification does not forbid a repeat, and a client that sends one means nothing harmful by it.

### Rejected: a lower entry cap

It makes the multiplication smaller, not absent, and refuses honest queries.

### Rejected: cap the bytes of the answer

With one document for each distinct device, the answer is bounded by the keys that are stored.

### Negative Consequences

* A query may still name many distinct devices with large documents; that is the stored size, bounded by
  [ADR-0338](0338-bound-the-shape-and-size-of-uploaded-keys.md) and the entry cap.
