# The EDUs of a request share one transaction for each server, and no change sends none

* Status: accepted
* Date: 2026-12-25

## Context and Problem Statement

Since ADR-0921 the EDUs of a request are one commit for each 512 transactions. Each EDU was still a transaction, and so
a place in the outbound queue, of its own. A user with many devices took one for each device and server with one
request, and an empty signature upload or a repeated receipt did it again while changing nothing. 4096 places are
shared by all users, and an event that finds none is not sent.

## Decision Outcome

* `OutboundEduBatch` puts all EDUs for one server into one transaction, in the order they were added, up to 100 EDUs
  (the spec's limit) and one queue place of 32 KiB (ADR-0947). A larger EDU goes alone.
* A pass of a job, the idle sweep or the typing expiry, is one batch, and the stream positions of a request are one
  commit (`database::allocate_sync_stream_ids`).
* What changes nothing is not stored, sent or announced: a receipt where it is already, `typing: false` of a user who
  is not typing, a join of a room the user is in, and device keys, signatures, cross-signing keys or a device name that
  are stored and were announced.
* **"Stored" is not "announced".** The announcement follows the commit, and when it fails the client repeats the
  request (ADR-0319). So `AnnouncedDeviceChanges` remembers what was announced, and only a change that is in both the
  store and that record is skipped. It is in memory and bounded: what is forgotten is announced once more. It compares
  BLAKE2b digests: the user chooses the content, and a change that shares a weaker hash with the last one would be told
  to nobody.
* **The record is of a change and the servers it was told to.** It counts only while the same servers share a room with
  the user. A join tells a new server of the devices, but the queue may refuse that, and the client's next upload is
  then the only thing that tells it.
* An upload of no signatures at all tells no other server. Local users are still told of a device change, as before: it
  is one commit and takes no place in the queue.
* `typing: true` that is repeated goes to the other servers every 10 seconds. They forget a typing user by themselves,
  after 30 seconds or more, so it may not be sent only once.

Rejected: to record nothing for a user who shares a room with no other server. It leaves out the user who shares one
with some servers when another one comes.

Rejected: a queue that merges a new EDU into a waiting transaction. A transaction that was tried may not change, and
the merge would have to read bodies under the worker's mutex.

## Consequences

* A request takes one place for each server, or a few when its EDUs are over 32 KiB. A user who really changes something
  with each request still takes one each time; ADR-0963 keeps places for events.
* The device lists that a join of a remote user sends go through the router, still one transaction for each device. They
  go to one server and are bounded by its share (ADR-0177).

* A repeated upload is announced once more to all of a user's servers when one of them has come or gone since.

## Links

* Extends [ADR-0921](0921-one-request-commits-a-fixed-number-of-times-and-one-key-backup-upload-holds-at-most-5000-sessions.md)
* Tests: `tests/integration/test_outbound_edu_cost_flow.cpp`, `tests/unit/test_announced_device_changes.cpp`
