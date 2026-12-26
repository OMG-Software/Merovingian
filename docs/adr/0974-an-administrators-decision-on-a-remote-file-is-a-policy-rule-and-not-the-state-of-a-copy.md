# An administrator's decision on a remote file is a policy rule and not the state of a copy

* Status: accepted; amends [ADR-0119](0119-media-bytes-live-in-the-database-and-are-read-on-demand.md) (a cached copy does not answer for a moderated file) and [ADR-0500](0500-the-policy-rule-api-accepts-only-scopes-something-reads.md) (a scope that is listed and deleted through the API, but not written); amended by [ADR-0982](0982-a-decision-on-a-remote-file-holds-for-every-spelling-of-the-server-it-names.md) (the canonical server name)
* Deciders: James Chapman
* Date: 2026-12-25

Technical Story: security audit run-1 (2026-12-22), a remote file that comes back after its removal

## Context and Problem Statement

An administrator quarantines or removes a stored item by its local media ID. For a copy of a remote file, that state was
all that was stored. The copy goes when its lifetime is over (24 hours by default), when another file needs its place, or
at once when the cache is off. The next request then fetched the file again and served it. Another spelling of the server
name got the file without any wait. Where is the decision kept, so that only an administrator ends it?

## Considered Options

1. Never expire or evict a moderated copy. The decision would pin its record in the cache, and a cache with few places
   would fill with them. It does not cover another spelling of the name.
2. A new table for these decisions. It needs a migration, and routes to list and end them.
3. A policy rule with a scope of its own.
4. A rule of the scope `media`, which exists. It names a media ID only, so it blocks the files of every server with that
   ID, a local one too, and it answers 403.

## Decision Outcome

Chosen option: 3.

* The rule has the scope `remote_media` and the entity `<server name>/<media ID>`, with the server name in lower case and
  without `:8448`. Its action is `quarantine` (answered 451) or `deny` (answered 404), as the copy was answered before.
* `commit_local_media_moderation` writes or deletes it in the transaction of the moderation itself.
* `remote_media_decision_refusal` is asked before the cache and before any fetch, again when a fetch ends, and after each
  release of the runtime lock. A copy that arrives after the decision is neither stored nor served.
* An administrator's release deletes the rule, and records that as the admin action `trust_safety.policy_rule.delete`, as
  a deletion through the API does. Otherwise another copy of the file that is still held, made under another spelling by
  an earlier version, would bring the rule back at the next start. When the copy is gone, or was removed, its local
  media ID leads nowhere. Then the administrator deletes the rule with `DELETE
  /_matrix/client/v3/admin/safety/policy_rules/remote_media/{entity}`. A removed copy without a rule does not answer
  any more, so the file is fetched again at once.
* `PUT` does not accept the scope. To block a file that was never fetched, the scope `media` is there.
* A quarantine by the media policy or the scanner writes no rule. It is a verdict on the bytes, and the next fetch is
  judged anew.
* At the start, main writes the rules for copies that an earlier version moderated: each removed copy, and each held one
  that has a `media.quarantine` action. A rule that an administrator deleted is not written again. The server does not
  start if a rule cannot be written.

There is no limit on the number of rules, as for the other scopes: only an administrator adds one.

### Positive Consequences

* Expiry, eviction, a cache that is off, a restart and the spelling of the name do not end a decision.
* The decisions on remote files are in a list, with their reasons.

### Negative Consequences

* The same bytes under another media ID, or from another server, are another file. This was so before.
* A release allows the file, and not its bytes. With `remote_fetch_media_policy = quarantine` the next fetch is held again.
* A decision made by an earlier version whose copy is already gone cannot be found.
