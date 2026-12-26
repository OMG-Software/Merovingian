# To-device deliveries are charged to their sender

* Status: accepted
* Date: 2026-12-25

## Context and Problem Statement

A to-device message to `*` is one delivery for each device of its recipient, up to 1000. It has been one commit since
ADR-0901, but it is still 1000 rows to write and to evict with `runtime.mutex` held. The request and EDU limits count
it as one, so a sender within every limit could ask for hundreds of thousands of rows a minute.

## Decision Outcome

* `ToDeviceDeliveryBudget` counts the deliveries to local devices of each sender in a window of 60 seconds. A sender is
  a local user, or a remote server as a whole. Both paths charge it: `PUT /sendToDevice` and the EDU sink. Only what was
  stored is charged, after its commit: a client repeats a request that failed, and must not be refused for that.
* A sender that has used up 12,000 waits for the window to end. The request that passes the limit is served whole, so
  no single one within the other limits can become impossible.
* A client gets `429 M_LIMIT_EXCEEDED` with `retry_after_ms` and `Retry-After`, before anything is queued or stored.
* A server gets `429` for the transaction (`EduDispositionStatus::rate_limited`, also over the worker's channel). The
  transaction is not recorded, so its retry is processed. EDUs that were taken in are recognised as replays, which are
  not charged, so each retry gets further.
* At most 4096 senders are remembered.

Rejected: dropping the EDU with a 200. A lost room key makes messages unreadable.

Rejected: a configuration key. It would be a way to turn the limit off.

## Consequences

* The budget of a server is one for all of its users, as its EDU limit is. One of them can delay the others'
  transactions to this server by up to a minute at a time.
* The spec lists no `429` for `PUT /send/{txnId}`. This server answers it for the request limits already.

## Links

* Extends [ADR-0335](0335-bound-the-to-device-queue-in-bytes-per-recipient.md)
* Tests: `tests/unit/test_to_device_delivery_budget.cpp`, `tests/integration/test_to_device_delivery_cost_flow.cpp`
