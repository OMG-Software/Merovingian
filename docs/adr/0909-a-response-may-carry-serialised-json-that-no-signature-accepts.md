# A response may carry serialised JSON, which no signature accepts

* Status: accepted
* Date: 2026-12-22

Technical Story: security audit run-1, several endpoints hold trees of stored events until the response is written.

Amended 2026-12-22: `SerializedArrayWriter` is a third way to make a `SerializedJson`. It takes `Value`s only, writes each
with `serialize_response`, and joins them into one array. It takes no text, so the rule below holds: nobody is trusted.

## Context and Problem Statement

`/sync`, `/state`, `/members`, the key backup and the account data build a response as one tree of `Value`s. Each
stored event in it is parsed and stays a tree until the whole response is written, at 23 to 64 bytes of memory for each
byte of its JSON. The response itself is only text again.

How can a response hold finished JSON as text, without a way to splice text that is not JSON, and without a way for
such text to reach a hash or a signature?

## Decision Drivers

* Spliced text that is not one whole JSON value changes the meaning of the response around it.
* A signature covers canonical JSON. Text that nobody canonicalised must never be part of one.
* About 100 files read a `Value` with `std::get_if`. They must keep working unchanged.

## Considered Options

1. A new alternative of `Value`, `SerializedJson`, that only a new response serialiser accepts.
2. The same alternative, accepted by `serialize_canonical` and refused by `serialize_canonical_strict` only.
3. Responses built as strings, piece by piece, at each call site.
4. A smaller tree.

## Decision Outcome

Chosen option: 1, because it is refused everywhere by default and accepted in one place.

* `SerializedJson` has a private constructor and two factories. `from_value` takes the output of our own serialiser.
  `from_text` takes text that `parse_json` has just accepted. There is no factory that trusts its caller, not even for
  text the store wrote: the check frees its tree at once, so it costs time and no lasting memory, and a damaged row
  then stays out of the response.
* `serialize_response` writes the text byte for byte. It is for response bodies only.
* `serialize_canonical` and `serialize_canonical_strict` refuse it with `serialized_json_not_allowed`.
  `serialize_canonical` refuses too because its output is not only sent: some call sites sign it, and others store it.
* A reader sees none of the JSON types. `std::get_if` for each of them returns null.
* An object that was moved from is empty, and `serialize_response` refuses it rather than leave a hole.
* The serialisers write a `RawNumber` only if its token is one JSON number. The token is a public member, so a moved-from
  or a hand-made one could otherwise leave a hole or add members of its own.
* No serialiser writes an infinity or a NaN any more. JSON has no text for them, and `from_value` could otherwise have
  made text that is not JSON.
* The serialisers append to one buffer. Before, each level of nesting copied everything below it.

### Positive Consequences

* A finished event in a response costs the size of its JSON.

### Negative Consequences

* The bytes of `from_text` go out as they are, so a response can hold unsorted keys and spaces. JSON allows both.
* An event whose content is a `SerializedJson` can never be redacted, hashed or signed. `events::redact_event` takes
  the content apart, and would replace one that is not an object with an empty one, so it refuses a content or a
  `third_party_invite` that is serialised. A caller must stop at that error and never go on with the event as it was.
  Make the text last, after everything that reads the event.

## Pros and Cons of the Options

### 2. Accepted by `serialize_canonical`

* Good, because `json_serialize` would need no change.
* Bad, because signatures are made and checked over the output of `serialize_canonical` too
  (`src/homeserver/RoomService.cpp`, `src/federation/RemoteKeyCache.cpp`).

### 3. Strings at each call site

* Bad, because every call site then has to get escaping, commas and duplicate keys right by itself.

### 4. A smaller tree

* Bad, because every reader of `Object` and `Array` depends on their types, and a tree stays several times larger than
  its text.

## Links

* Follows the pattern of `RawNumber` in [ADR-0398](0398-a-number-outside-canonical-json-costs-one-pdu-not-the-transaction.md)
