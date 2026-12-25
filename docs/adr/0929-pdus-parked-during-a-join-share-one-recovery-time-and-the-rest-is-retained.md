# PDUs parked during a join share one recovery time and the rest is retained

* Status: accepted
* Date: 2026-12-22

Technical Story: 22 December 2026 security audit, follow-up to finding M-12. Refines
[ADR-0165](0165-retain-unresolved-federation-pdus-and-retry-them.md) and
[ADR-0370](0370-a-parked-pdu-and-every-later-ingest-use-the-room-version-the-create-event-declares.md).

## Context and Problem Statement

Up to 32 PDUs that arrive while a join runs are parked and applied after its commit, before the client gets its answer. One that
names history this server lacks starts a recovery that may take `backfill.timeout` (45 s). The PDUs come from the room's own
servers, so a hostile one could hold the joining client's request, and its outbound slot, for 32 recoveries in a row.

## Considered Options

* One deadline of `backfill.timeout` for all of them; what is left then goes to the retained PDUs
* Retain every parked PDU and let the retry job apply it
* Drop what is left after the deadline

## Decision Outcome

Chosen option: one deadline. While it lasts the PDUs are applied as before. A recovery that runs when it passes ends
with it ([ADR-0949](0949-a-recovery-of-missing-pdu-history-needs-a-permit-and-nothing-waits-for-one.md)). After it, a
PDU whose signatures were checked under the room's version is retained with `defer_unresolved_pdu`, and the retry job,
which runs outside any request, is woken for it. The same holds, at any time, for a PDU that this server could not take
in for a reason of its own (`main_overloaded`, `internal_error`), such as no room for one more key lookup: `/send` would
report that, and the sender would send the PDU again. The limits of the retained set hold for it; one that does not fit
is dropped with a warning, and the room's next event leads back to it.

Retaining all of them was rejected because an ordinary join would then return before the messages sent during it are there.
Dropping them was rejected because their sender has had its `200` and does not send them again.
