# src/push/ — Push Notifications

Push rule evaluation (Client-Server API) and the outbound Push Gateway API client.

Spec authority:
- Push rules: [client-server-api.md](../../docs/matrix-v1.19-spec/client-server-api.md), "Push notifications"
- Gateway delivery: [push-gateway-api.md](../../docs/matrix-v1.19-spec/push-gateway-api.md)

## Key files

| File | Responsibility |
|---|---|
| `PushRules.cpp` | `parse_push_ruleset` / `evaluate_push_rules`: pure, in-memory rule evaluation against an event |
| `UserPushRules.cpp` | `UserPushRules`: one user's rules over the server defaults; the Push Rules API's create, order, delete, enable and re-action edits, and their validation and bounds (R19, ADR-0204) |
| `PushGatewayClient.cpp` | `PushGatewayClient::notify`: builds and sends `POST /_matrix/push/v1/notify`, parses `rejected_pushkeys`; `push_gateway_host_is_allowed`, the operator's gateway allowlist (ADR-0889) |
| `GatewayCircuitBreaker.cpp` | `GatewayCircuitBreaker`: per-host consecutive-failure circuit with a cooldown and one probe per window (OUT-3) |
| `GatewayInFlightLimiter.cpp` | `GatewayInFlightLimiter`: requests in flight per gateway host and per resolved address, capped; `PushGatewayClient::notify` holds a slot for the length of a request (F-79, ADR-0409) |
| `PushRetryQueue.cpp` | `PushRetryQueue`, `push_retry_backoff`, `push_delivery_should_retry`: the bounded queue of notifications to send again, and when (R14, ADR-0206) |
| `EmailDigestQueue.cpp` | `EmailDigestQueue`, `email_digest_backoff`: which kind `"email"` pushers have a digest email due, and when; the delay, throttle, fold and retry policy (ADR-0219), and the first notification each one is about (ADR-0943) |

The server-default ruleset is in `homeserver/DefaultPushRuleset.cpp`; delivery scheduling and the
concurrency caps are in `homeserver/PushDispatch.cpp`; every attempt and the retry job are in
`homeserver/PushRetry.cpp`.

## Rules — non-negotiable

1. **`PushRules.cpp` is pure: no I/O, no database, no locks.** The caller supplies room member
   count, power levels and display name in `PushEvaluationContext`, so evaluation is safe while
   `runtime.mutex` is held.
2. **An unrecognised condition kind never matches** ("Unrecognised conditions MUST NOT match any
   events"). Parse it to `PushConditionKind::unknown`; do not guess.
3. **`.m.rule.master`, when enabled, always wins.** Otherwise kinds are checked in precedence order
   override > content > room > sender > underride, and the first enabled match wins.
4. **A gateway URL is attacker-influenced** — any client can register a pusher pointing anywhere.
   `notify` resolves it through `federation::CachedServerDiscovery::lookup_addresses_filtered`,
   which rejects private, loopback, link-local, CGNAT, NAT64, multicast, and reserved addresses
   before any outbound connection is attempted. Never perform a direct DNS lookup or accept a
   client-supplied address. `TestForcedPushGatewayResolution` is the only bypass and is always
   empty in production.
5. **The URL must be HTTPS with a path of exactly `/_matrix/push/v1/notify`** —
   `parse_push_gateway_url` enforces this before any request is built.
5a. **Only a gateway host on `server.push.allowed_gateway_hosts` is accepted or sent to** (CASA 7.1.2,
   ADR-0889). `push_gateway_host_is_allowed` is the one comparison: exact, case-folded host names, port ignored;
   never add a wildcard or suffix match. `POST /pushers/set` refuses any other host (`400 M_INVALID_PARAM`, never
   for `kind: null`). Delivery checks again: `dispatch_push_deliveries` drops the pusher before batch admission,
   `attempt_push_delivery` before the circuit breaker, and `notify()` after the `enabled` gate and before the limiter
   or any lookup, returning `gateway_not_allowed` (not retried, not counted against the circuit). A new delivery path
   checks before it takes any slot. The list is in addition to the
   SSRF gate of rule 4, never instead of it: a test that proves rule 4 lists its host first.
6. **`notify()` fails closed when `server.push.enabled` is false** (the default): no DNS, no
   connection, no bytes leave the process.
7. **`Device.data` forwards the pusher's registered `data` verbatim except `url` and `format`**, as
   the spec requires ("the data dictionary passed in at pusher creation minus the url key").
8. **This client never touches the database.** The caller owns removing pushers named in
   `rejected_pushkeys`.
9. **Delivery and registration are both capped.** Background deliveries past
   `server.push.max_in_flight_deliveries` wait in a bounded line (ADR-0978), each recipient
   has an in-flight cap of its own, at most `server.push.max_pushers_per_delivery` pushers are
   contacted per event (ADR-0029), `POST /pushers/set` refuses a user's pusher beyond
   `server.push.max_pushers_per_user` and a pusher over the lengths in `PusherLimits.hpp`, and `GatewayCircuitBreaker`
   skips a gateway host that could not be reached several times in a row (ADR-0151, OUT-3). Only a transport failure
   or a slow answer (more than half of `total_timeout_seconds`, ADR-0409) counts (`gateway_circuit_outcome`); never
   count a prompt HTTP answer such as a 5xx, which concerns one notification on a host other users share. A recipient
   batch holds its slot for at most twice `total_timeout_seconds` plus one attempt (`push_batch_deadline`; the pushers
   it did not reach are queued with `defer_push_delivery`), and `PushGatewayClient::notify` takes a
   `GatewayInFlightLimiter` slot per gateway host (an eighth of `max_in_flight_deliveries`) and per resolved address
   (a quarter), returning `busy`, which is retried and not counted against the host. `PushBatchAdmission` (ADR-0634)
   decides whether a recipient batch starts: a quarter of `max_in_flight_deliveries` is kept for batches whose gateway
   hosts have all answered promptly within the hour (`GatewayCircuitBreaker::reachable_recently`), and one host
   carries at most an eighth of the budget. A refused batch waits in `PushWaitingLine`, where the senders take turns
   (`WaitingPushBatch::sent_by`: a local user, or a remote server), and the delivery task that frees a slot takes the
   next batch (ADR-0978). Never drop a batch because a slot is taken, never give a slot back without looking at the
   line under the same hold of `push_schedule_mutex_`, and never let one sender fill what others wait in. The delivery
   caps are applied in `homeserver/PushDispatch.cpp` and the breaker in `homeserver/PushRetry.cpp`; any change to how
   push is invoked must preserve them. Only an answer within an eighth of the total timeout proves a host
   (`GatewayCircuitOutcome::reachable`); a slower answer within half is `unproven_answer`, which revokes the proof
   without counting as a failure, and past the unreserved share a host carries at most a quarter of the per-host cap
   (ADR-0721).
10. **No network call here runs under the caller's locks**, matching the project rule that
    `runtime.mutex` is never held across a blocking call.
11. **Glob matching stays linear and never uses `std::regex`** (ADR-0175). Evaluation runs per
    local recipient, per event, under `runtime.mutex`, on values the sender controls. Do not
    allocate per character or try every substring pair. The `[push][security][sp01]` scenario
    in `tests/unit/test_push_rules.cpp` checks the matchers against the old implementation on
    seeded random cases; a change to the matchers must keep it passing.
11a. **Every `content.body` match draws from one budget per evaluation and searches a bounded prefix** (ADR-0343).
    `evaluate_push_rules` gives all of a recipient's body globs `max_push_glob_steps_per_evaluation` steps together
    and searches the first `max_push_glob_body_bytes`; a glob that runs out does not match and the result carries
    `glob_budget_exhausted`. A new matcher over a sender-chosen value takes steps from the same `GlobBudget`. Evaluations that run many times for one request (the push badge of an event) lend one `PushEvaluationBudget` to all of them through the `evaluate_push_rules` overload that takes it (ADR-0722).
    `PushRuleUnreadClassifier` is bounded by calling the same function.
    Every other `event_match` key draws from the same budget (ADR-0607): a pattern with a wildcard does
    not match a value over `max_push_glob_key_value_bytes` (4096), a deliberate departure from the spec's
    whole-value match, since the whole value cannot be judged on a prefix; `event_property_contains`
    charges its array length; a wildcard-free pattern and `event_property_is` are never charged or refused, so the
    default rules still run when the budget is spent. Values are views, never copied before a bound.
    Resolving a key path charges the members it scans past 64 per object (C25, ADR-0723), so a very wide event stops
    matching conditions on its keys once the budget is spent while ordinary events are unaffected.
11a-1. **What each recipient of one event costs comes out of the event's `PushFanoutBudget`** (ADR-0979): the bytes of
    their rules, ignore list and member event that are parsed, and their matcher steps. Read a recipient's rules in the
    fan-out through `PushRecipientRulesCache::find`, never with `load_push_ruleset`. A new cost for each recipient gets
    an own share and a pool there.
12. **A user's rules are bounded before they are stored, and again when they are read**
    (ADR-0204). `UserPushRules` refuses a rule past `server.client_api.max_push_rules_per_user`
    and any rule over the per-rule bounds in `UserPushRules.hpp` (ID, pattern and string
    lengths, condition and action counts, canonical size). The stored `m.push_rules` content is
    read through the same validator, so a rule that would be refused now is skipped. Do not add a
    path that evaluates stored rules without going through `UserPushRules`
    (`homeserver::load_user_push_rules` / `load_push_ruleset`).
13. **Failed notifications are retried from the bounded queue only** (R14, ADR-0206). An HTTP error
    or an unreachable gateway is retried with exponential backoff (`push_retry_backoff`) up to
    `push_retry_max_retries`; nothing else is (`push_delivery_should_retry`). The queue's bounds
    (`push_retry_queue_capacity`, `push_retry_per_user_capacity`) drop, never block, and it is the sender with the most
    in it who loses a retry (ADR-0978). A rejected
    pushkey drops its queued retries, and so does a deactivated account's pusher
    (`drop_pusher`, ADR-0411). `take_due` takes retries one recipient and one sender at a time in turn, and the one
    retry thread stops starting attempts after `push_retry_batch_budget`, puts the retries it had
    not reached back with `return_untried`, and sends retries with a total timeout of at most
    `push_retry_total_timeout` (ADR-0410): never take a batch and let a loop run it to the end
    without checking the budget and `stop`. Every attempt goes through `homeserver::attempt_push_delivery`,
    which keeps the circuit breaker and rejection handling in one place; never sleep in a delivery
    task to retry, which would hold an in-flight slot (ADR-0028).

14. **Email pushers send a delayed, throttled digest of the unread count, to the account's own
    email 3PID only** (ADR-0219). `EmailDigestQueue` decides when; `homeserver/EmailPush.cpp`
    re-checks the pusher, the address and the count before each send, and `src/email/` sends.
    Push delivery only notes the notification, under `runtime.mutex`, and never sends. The queue
    is bounded (`email_digest_queue_capacity`) and drops past it.

## Testing

- `tests/unit/test_push_email_digest_queue.cpp` — email digest delay, fold, throttle, retry, bounds and concurrency
- `tests/integration/test_email_push_flow.cpp` — email pushers end to end against a mock SMTP relay
- `tests/unit/test_push_rules.cpp`, `tests/unit/test_default_push_ruleset.cpp` — evaluation and default ruleset
- `tests/unit/test_user_push_rules.cpp` — user rules over the defaults: ordering, refusals, bounds, round trip
- `tests/conformance/test_push_rules_api_conformance.cpp` — Push Rules API and `m.push_rules`
- `tests/unit/test_push_gateway_client.cpp` — request building, response parsing, SSRF gate
- `tests/unit/test_push_retry_queue.cpp` — backoff, retry classification, queue bounds and concurrency
- `tests/unit/test_push_waiting_line.cpp` — turns of the senders, and who loses a place in a full line
- `tests/integration/test_push_user_isolation_flow.cpp` — one user's gateways or messages against another's notifications
- `tests/unit/test_push_gateway_in_flight_limiter.cpp` — per-host and per-address in-flight caps, all-or-nothing keys, concurrency
- `tests/unit/test_push_pusher_store.cpp` — pusher persistence
- `tests/conformance/test_push_notifications_conformance.cpp` — spec conformance
- `tests/integration/test_push_delivery_flow.cpp` — end-to-end delivery

## Key docs

- `docs/architecture.md` — "Fire-and-forget background work" and the push-notifications entry
- [ADR-0010](../../docs/adr/0010-run-fire-and-forget-work-as-parked-futures.md) ·
  [ADR-0028](../../docs/adr/0028-drop-push-deliveries-at-the-concurrency-cap.md) ·
  [ADR-0029](../../docs/adr/0029-bound-pusher-delivery-rather-than-registration.md)
