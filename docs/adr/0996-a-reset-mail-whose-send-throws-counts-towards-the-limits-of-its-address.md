# A reset mail whose send throws counts towards the limits of its address

* Status: accepted; amends [ADR-0973](0973-strangers-cannot-use-up-the-sessions-codes-or-mails-of-a-password-reset.md) (a mail that never left this server takes no place, except when its send threw)
* Deciders: James Chapman
* Date: 2026-12-31

## Context and Problem Statement

ADR-0973 says that a mail takes no place in the day's mails of its address when the relay was not handed a byte of it.
The send task learns this from `SmtpSendOutcome::message_offered`. When `send_smtp_message` throws, for example for want
of memory, there is no outcome. It can throw before the SMTP session, while it builds the request. It can also throw
after the session, because it allocates the text of the outcome when the relay may already have the message. Does such a
mail count?

## Considered Options

* The mail counts.
* The mail does not count.
* `send_smtp_message` tells its caller, also when it throws, whether the message was offered.

## Decision Outcome

Chosen option: "The mail counts", because the limits stop mail bombing, and the task cannot tell whether the relay has
the message. `PasswordResetMailFate::never_left` is set only from an outcome that says `message_offered == false`. The
handler for an exception logs `password_reset.mail_failed` and never sets it.

### Positive Consequences

* No failure of this server lets an address get more mails than ADR-0973 allows.

### Negative Consequences

* A mail whose send threw before the session takes a place, although nobody can have received it. The owner may then
  wait longer for the next one. A send throws only on a fault such as exhausted memory, so this is rare.

## Pros and Cons of the Options

### The mail does not count

* Bad, because a mail that the relay delivered would not count, so the address could get more than its limit.

### `send_smtp_message` tells its caller, also when it throws

* Good, because a mail that threw before the session would take no place.
* Bad, because the abuse limit would then depend on a second result that every later change to the function must keep
  right, for a fault that is rare.
