# A requirement met but for one owner-agreed case has the status Exception

* Status: accepted; amended by [ADR-0895](0895-cleartext-url-previews-stay-as-an-owner-agreed-exception.md) (2026-12-22)
* Deciders: the project owner
* Date: 2026-12-22

Technical Story: review findings on OMG-Software/Merovingian#614 against CASA 4.1.1 and 7.1.1. Amends
[ADR-0879](0879-casa-is-the-security-minimum-and-the-pr-author-checks-every-change-against-it.md).

## Context and Problem Statement

`docs/casa-requirements.md` marked CASA 4.1.1 (TLS on every connection) and 7.1.1 (webhooks over HTTPS) as Met. Each
row then named a case the owner had agreed to leave in cleartext: the loopback admin listener (ADR-0887), and
application-service hosts on `appservice.allow_cleartext_hosts` (ADR-0881). The review of #614 pointed out that Met
claims that the control holds, while the status table had no value for "met, except for a case the owner accepted".
Gap would be untrue as well, because the owner decided to keep both cases and the gap list is for work that is still
to be done. How should the document record a requirement that holds everywhere but in a case the owner agreed to?

## Decision Drivers

* Nothing hidden: a reader must see from the status alone that a requirement is not met in full.
* A Gap blocks feature work until it is fixed (ADR-0879 rule 4). An owner-agreed case is not work still to be done.
* Making a case an exception, or widening one, must need the owner, just as lowering a status does.
* The tooling check must hold the new status to the same rules as Gap.

## Considered Options

* Keep the rows as Met, with the cases named in the row text.
* Add a status, Exception, with its own list.
* Mark the rows as Gap.

## Decision Outcome

Chosen option: "add a status, Exception, with its own list", decided by the owner.

* **Exception** means met in every case but one that the owner agreed to leave. The row names the case. The new
  [owner-agreed exceptions](../casa-requirements.md#owner-agreed-exceptions) list gives each one a number (E1, E2,
  and so on), the requirements, the case, the ADR that records the owner's agreement and the risk that remains.
* In order from strongest to weakest: Met, By design, Not applicable and Owner; then Exception; then Gap. Moving a row
  down this order lowers its status under rule 3, and so does adding an exception or widening one's case. Each needs
  the owner's agreement first.
* An exception does not block feature work. Closing one removes its entry, and its number is never reused. A row
  covered by another entry stays Exception; it goes back to Met only when its last exception closes.
* `tests/tooling/test_casa_requirements.py` checks that the exception list names exactly the Exception rows, and that
  each entry gives requirement numbers and, in its owner's-agreement cell, an ADR that is a regular file in
  `docs/adr/`, not a symlink. A link in that cell must be `[ADR-NNNN](adr/NNNN-name.md)` for that ADR's own file, and
  any other link form is refused rather than parsed. It also refuses any entry it cannot read, in either list, so
  that a stale entry written as a list item, or as a table row without its leading pipe, cannot pass unseen. A table
  row with an escaped pipe (`\|`) is refused in both lists and in the requirement table, because the cell split would
  read the escape as a cell boundary and move the cells.
* 4.1.1 and 7.1.1 are now Exception: E1 is the loopback admin listener, and E2 is the listed application-service
  hosts.

### Positive Consequences

* The status column tells the truth about both rows without making them look like open work.
* A new exception is as visible, and as hard to add, as a lowered status.

### Negative Consequences

* One more status for authors and reviewers to learn.
* Other cleartext paths that row 4.1.1 lists under ADR-0880 (a loopback listener behind a reverse proxy, SMTP to a
  loopback relay) are not exceptions here. Each stays as ADR-0880 judged it until the owner decides otherwise.
  `http` URL previews were one of them until the owner made them exception E4
  ([ADR-0895](0895-cleartext-url-previews-stay-as-an-owner-agreed-exception.md)).
