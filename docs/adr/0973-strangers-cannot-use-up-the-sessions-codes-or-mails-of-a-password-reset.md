# Strangers cannot use up the sessions, codes or mails of a password reset

* Status: accepted; amends [ADR-0481](0481-password-reset-by-email-is-answered-alike-and-completed-with-a-short-code.md) (the code is kept with the address, not with a session), [ADR-0684](0684-identity-validation-sessions-are-capped-per-rate-limit-client-key.md) (each purpose has its own pool) and [ADR-0685](0685-a-password-reset-address-keeps-one-code-per-interval-and-a-daily-mail-cap.md) (its claim that nobody can stop the owner was wrong); amended by [ADR-0996](0996-a-reset-mail-whose-send-throws-counts-towards-the-limits-of-its-address.md): a mail whose send threw takes a place
* Deciders: James Chapman
* Date: 2026-12-25

Technical Story: security audit run-1 (2026-12-22), anonymous requests that stop password resets by email

## Context and Problem Statement

`POST /account/password/email/requestToken` needs no account. Strangers could stop a reset in three ways.

* All validation sessions shared one pool of 1024. Sessions for addresses that nobody holds filled it, and then every
  owner was answered 429.
* A mailed code was kept in the session that asked for it. A stranger asked, sent six wrong codes, and the code was gone
  before the owner had typed it. ADR-0685 said that this could not happen.
* An address gets ten mails a day. One client could cause all ten in ten minutes.

Email is the only way to recover a forgotten password. The answers must still not tell whether an address has an
account (ADR-0481). How is a reset made to work whatever strangers ask for?

## Considered Options

For the sessions:

1. Store nothing for an address without an account. After six wrong codes the answers differ, which is the oracle that
   ADR-0481 removed.
2. A larger pool, or one that drops the oldest session. The first moves the price. The second lets strangers drop the
   owner's session.
3. A `sid` that this server can verify, so that a session the pool dropped can be made again.

For the mails, with ten a day at most:

4. Pace them, and give one client only some of them.
5. Let the last code live until the next mail is possible, up to a day. This leaves no gap at all, but it makes a code
   live longer than 15 minutes, which the CASA document lists as a weakness that must not get worse.
6. Allow more than ten mails a day. This gives back the mail bombing that the cap stops.

## Decision Outcome

Chosen options: 3 and 4.

* **A session is a cache of its `sid`.** The `sid` holds the time, a nonce and a keyed hash of the address, with a MAC
  over these and the `client_secret`. Password resets have a pool of their own, with the two configured limits. A client
  at its limit loses its oldest open session, and so does a full pool. Nobody is refused. When a dropped `sid` comes
  back, the session is made again. Whether an account holds the address plays no part in any of this. A session that is
  validated or used stays until it ages out, for it took a mailed code.
* **A code belongs to the address.** `PasswordResetAddress` holds the mails of the last day. Every session of the address
  is judged against every code that is still good. A code ends when it is used or 15 minutes after its mail. A session
  that used up its five tries loses only its own right to try.
* **Guesses are counted with the code.** One client gets 10 wrong guesses at a code, and all clients together 5120. That
  is the total that ADR-0685 accepted, and for one client it was 80. Over a limit the answer is the one to a wrong code,
  so the limits tell nobody that a code exists. The chance to guess a code of an address stays below 5 in 10^8 a day.
* **The mails of a day are paced.** The first five may go a minute apart, and each later one 4 hours after the one
  before. This never gives more than ten in 24 hours. One client causes at most three. That leaves two of the five, so a
  single client cannot make an owner wait who was mailed once that day.
* **A mail that never left this server takes no place.** When the relay was not handed a byte of the message, the mail
  counts only for the minute between two. The next mail takes its place in the record and also its count of wrong
  guesses, so a relay that is down gives nobody more guesses at a code. When the connection breaks later, the relay may
  have taken the mail, and it counts.
* **A locked account is sent no mail and gets no new password.** An administrator locks an account that somebody else may
  hold. The answer to `requestToken` is the usual one. A suspended user may reset the password: they stay signed in, and
  may still secure the account.
* **Registration and third-party address sessions keep refusing.** Each has its own pool now. An identity server has
  mailed a code for each of those sessions, so one that is dropped is a loss. When such a pool is full, the client that
  holds the most gives up its oldest session, if it holds at least two more than the one that asks. A client with one
  session never loses it.

A rule for new code: what one caller can use up must not be what another caller needs. Where the answers may not tell
the two apart, take the limit from data that is the same for both.

### Positive Consequences

* No number of anonymous requests stops a reset for the users of the server.
* A mailed code works for its owner whatever others do with their sessions.

### Negative Consequences

* A stranger with two or more client addresses can still spend the five quick mails. The owner then waits up to 4
  hours for the next one, and it may be mailed when the owner is not looking. Option 5 would close this gap. It needs the
  owner of the project to accept a longer life for a code.
* A stranger with 512 client addresses can use up the 5120 guesses at one code before its owner types it.
* An owner who asks a fourth time in a day from one client address is answered 200 and gets no mail.
* With a full pool, a stranger can get more than five tries on one session. The limits on the code still hold.
* Strangers with many client addresses and a token for a trusted identity server can still fill the pools for
  registration and third-party addresses. It takes 1024 client addresses now and not 64.
* The codes are lost when the server restarts, as before.
* An expired code stays in memory, where nothing accepts it, until the next request for a reset mail or with a code, for
  any address. A job that wipes it earlier would protect a code that is good for nothing.
