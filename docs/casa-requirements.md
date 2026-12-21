# CASA requirements

Merovingian's security minimum is the App Defense Alliance's **CASA specification, version 2.1.1** (2026-06-03),
which is built on **OWASP ASVS 4.0.3**. All work on the project meets or exceeds it. This document lists each CASA
requirement in the project's own words with its ASVS reference, says how Merovingian meets it and what code or test
proves it, gives it a status, and records every gap.

This is the project's self-assessment. It is not a CASA certification, and no App Defense Alliance lab has assessed
it. The App Defense Alliance does not endorse it.

## Source and licence

The requirements come from the [CASA Specification v2.1.1](https://github.com/appdefensealliance/ASA-WG/blob/main/CASA/CASA%20Specification.md)
and its [Test Guide](https://github.com/appdefensealliance/ASA-WG/blob/main/CASA/CASA%20Test%20Guide.md), by the App
Defense Alliance Application Security Assessment Working Group, licensed under
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). The ASVS references are the ones that test guide
gives; ASVS is the [OWASP Application Security Verification Standard 4.0.3](https://github.com/OWASP/ASVS/tree/v4.0.3),
also CC BY-SA 4.0. The summaries below are this project's own short paraphrases, not the specification's text. Read
the specification for the exact wording and the audit procedure of each requirement.

## The CASA minimum

These rules bind every agent and contributor. The root [AGENTS.md](../AGENTS.md#security-minimum-casa),
[CONTRIBUTING.md](../CONTRIBUTING.md), the [coding rules](coding-rules.md#change-workflow) and the
[review skill](../.agent/skills/merovingian-review/SKILL.md) state them in short; this section is the binding text,
and it wins if they disagree ([ADR-0879](adr/0879-casa-is-the-security-minimum-and-the-pr-author-checks-every-change-against-it.md)).

1. **All work meets or exceeds CASA.** This applies to every agent and contributor and to every kind of change, not
   only changes labelled "security". A feature, a refactor, a dependency bump, a build or CI change and a doc change
   can each weaken a control.
2. **Whoever raises the pull request is responsible for it.** That includes an agent that prepares a pull request for
   its human. Before opening the pull request, the author checks the change against this document: the
   [code-area table](#code-areas-and-the-requirements-they-touch) gives the requirements each area touches. The pull
   request's **CASA requirements this touches** section names each requirement the change touches, by its CASA
   number, and how it still holds, or says why the change touches none. A reviewer's check is a second line of
   defence, not a substitute. A pull request that does not name its requirements is sent back.
3. **No erosion.** A change may not:
   - lower any requirement's status (for example from Met or By design to Gap);
   - remove or weaken the code or test named as a requirement's evidence;
   - widen a "Not applicable" reason, or add a surface that makes it untrue;
   - add a switch, build option or environment variable that turns a control off or loosens it (the ones that
     exist are listed under [Switches that loosen a control](#switches-that-loosen-a-control));
   - loosen any of the project's own security rules that go beyond CASA, in
     [the security coding rules](security-coding-rules.md), [the coding rules](coding-rules.md) or a directory
     `AGENTS.md`.

   If the work cannot be done without one of these, stop and ask the owner before raising the pull request. The
   owner's agreement and its reason are recorded in the pull request and, where it changes a row, in that row.
4. **A failure against CASA blocks the change**, whatever its severity: a change that makes a requirement fail, or
   makes a gap worse, is not merged. A newly found gap is recorded in the [gap list](#gaps), with its row set to Gap,
   and it is fixed before feature work. Recording a gap that the code already has, including correcting a status that
   was wrong, is neither a failure of the change that records it nor erosion under rule 3, because it makes this
   document true. The gaps found by the first assessment, when this minimum was adopted, are fixed before feature work
   in the same way.

A change that strengthens a control, or closes a gap, updates the affected rows in the same pull request.
`casa-requirements-tooling` (`tests/tooling/test_casa_requirements.py`) checks that every CASA v2.1.1 requirement has
exactly one well-formed row with a defined status, that each row names at least one repository file as evidence (a
directory alone is not enough), that the gap list names exactly the requirements whose status is Gap and that each of
its rows gives requirement numbers, and that every path named here under one of the project's top-level directories, or
as a file at the root, exists inside the repository (a `..` or symlink that leads out of it is refused). A root-level
file is recognised by its extension in any case, and its name must match the file's name exactly. A root-level file name
whose extension is one edit away from a recognised one, such as mkdocs.ymll, is reported as misspelt. A root-level file
with no extension is recognised only by name: CODEOWNERS, COPYING, Dockerfile, LICENSE, Makefile or NOTICE. It cannot
tell whether the evidence still proves the requirement: the author and the reviewer do that.

## Statuses

| Status | Meaning |
|---|---|
| Met | The project implements the control, and the named code and tests prove it. |
| By design | The architecture leaves no way to break the requirement (for example, no such feature or language exists), and the row says what keeps it so. |
| Not applicable | The requirement covers something Merovingian does not do or have. The row gives the reason; a change that adds the surface makes the row untrue and must re-assess it. |
| Owner | Met by how the project's own accounts, repositories and sites are run, not by the server's code. |
| Gap | Not met, or not proved. Every Gap is in the [gap list](#gaps). |

## Scope

CASA assesses a deployed web application and its web APIs. Merovingian is server software that an operator deploys,
so this document assesses what the project ships: the `merovingian-server`, `merovingian-fed-worker` and
`merovingian-thumbnail-worker` executables, their Client-Server, Server-Server, OAuth, account-page and operator
(`/_merovingian/admin/*`) interfaces, the default configuration, the example configurations and the OS packages.
Where a requirement also depends on the operator's deployment (a public TLS certificate, a reverse proxy, DNS), the
row says what the software enforces and what the documentation asks of the operator. The project's own GitHub
organisation, repository and documentation site are assessed as Owner rows.

Matrix behaviour that the [Matrix specification v1.19](matrix-v1.19-spec/index.md) mandates is noted where it
bears on a requirement. The specification does not lower the minimum: where it conflicts with CASA, the row says so
and the conflict is a Gap or a recorded owner decision.

## Requirements

Each row gives the CASA number, the ASVS 4.0.3 requirement the CASA test guide maps it to, a summary in this
project's words, the status, how the project meets it, and the evidence. Code is named by file and function; tests
by file and scenario name. Line numbers are left out because they change with every edit.

### 1. Authentication

| CASA | ASVS 4.0.3 | Requirement | Status | How it is met | Evidence |
|---|---|---|---|---|---|
| 1.1.1 | 2.2.1 | Sign-in resists brute force. | Met | `/login`, `/register`, `/refresh`, the `requestToken` and `submitToken` routes, the OAuth endpoints and the account pages are in the `auth_sensitive` rate-limit tier (20 per minute per address), checked before authentication. Failed sign-ins are throttled per account and source and per account, also for accounts that do not exist. User-interactive authentication has its own per-device counter. Every Argon2id hash passes an admission bound. | `src/http/RateLimit.cpp` (`rate_limit_tier_for`, `rate_limit_tier_default`); `src/homeserver/AuthService.cpp` (`record_failed_login`, `login_lockout_remaining_ms`). Tests: `tests/integration/test_login_throttle_http_flow.cpp` "Failed logins from one source do not lock the account out for other sources", "Distributed guessing against one account hits the per-account ceiling"; `tests/unit/test_http_rate_limit_tiers.cpp` "Rate-limit tiers classify client-server routes explicitly" |
| 1.1.2 | 2.3.1 | A system-generated initial password or activation code is random and expires soon (CASA: within 48 hours). | Met | The server generates no initial password: the bootstrap administrator's password comes from an operator file and meets the password policy. A registration token is minted only by a server administrator (`POST /_merovingian/admin/registration_tokens`) from 256 random bits and shown once. Every token expires: 24 hours by default and at most 48 hours, with no setting that turns the expiry off or makes it longer. A token may also carry a use limit, counted in the database before the account is created, and the token is judged again just before the account commits, so a token revoked or expired during the password hash creates no account. The server stores only a keyed hash. The retired `security.registration.token_file` is a startup error, and the packages create no token (ADR-0886). Registration is off by default. | `src/homeserver/RegistrationTokens.cpp` (`mint_registration_token`, `claim_registration_token_use`, `registration_token_use_still_holds`); `src/database/RegistrationTokenTable.cpp` (`registration_token_is_live`); `src/config/ConfigParser.cpp` (the retired `token_file` key). Tests: `tests/integration/test_registration_token_flow.cpp` "A registration token stops registering accounts when it expires", "A registration token cannot be minted to live longer than 48 hours or with a malformed request" and "A registration token with a use limit registers that many accounts and no more" and "A registration token revoked or expired while the password is hashed creates no account"; `tests/unit/test_registration_token_table.cpp` "A registration token can register only before its expiry and while it has a use left"; `tests/unit/test_config_parser.cpp` "Key-value config parser refuses the retired registration token file key" |
| 1.1.3 | 2.4.1 | Passwords are stored so that an offline attack is costly. | Met | Argon2id through libsodium `crypto_pwhash_str`, at the interactive cost (2 passes, 64 MiB), fixed in code. No setting lowers it; only the test binaries link a cheaper hash (ADR-0510). | `src/auth/Password.cpp` (`hash_password`, `password_matches`). Test: `tests/password_cost/test_production_password_cost.cpp` "The production code hashes at libsodium's interactive Argon2id cost" |
| 1.2.1 | 2.5.4 | No default credentials on a public interface. | Met | No account or secret ships with the software. Every secret is read from an owner-only file the operator or the package's setup creates at random (LiveKit key). Registration tokens are minted at random by an administrator and expire within 48 hours (ADR-0886); the packages create none. The example configuration holds only commented placeholders. Open registration needs an explicit setting and is logged CRITICAL at every start. | `config/merovingian.conf.example`; `packaging/livekit/merovingian-livekit-setup`. Test: `tests/unit/test_config_password_policy.cpp` "The password policy is strict by default" |
| 1.3.1 | 2.7.2 | An out-of-band code expires in reasonable time (CASA: a password-reset code within 7 days). | Met | The server issues one out-of-band code itself: the emailed password-reset code (ADR-0481). Its session lives 15 minutes from creation. Email and phone validation for adding a 3PID is left to a trusted identity server; without one the server refuses. | `src/homeserver/ClientServerRuntime.cpp` (`registration_validation_session_ttl_ms`); `include/merovingian/homeserver/PasswordReset.hpp`. Test: `tests/integration/test_identity_service_flow.cpp` "requestToken without a trusted identity server is refused and creates no session" |
| 1.3.2 | 2.7.3 | An out-of-band code works once. | Met | A reset code is spent when it is used and cannot be used again. | `src/homeserver/ClientServerRuntime.cpp` (`spend_password_reset_code`). Test: `tests/integration/test_email_push_flow.cpp` "A password-reset session is bounded, cannot validate without an account, and is single use" |
| 1.3.3 | 2.7.6 | An out-of-band code is securely random. | Met | Eight characters from a 32-symbol alphabet (40 bits) drawn with libsodium `randombytes_buf`. | `src/homeserver/PasswordReset.cpp` (`make_password_reset_token`); `src/crypto/Random.cpp`. Test: as for 1.3.2 |
| 1.3.4 | 2.7.6 | An out-of-band code resists brute force (CASA: 20 bits or more, rate-limited under 64 bits). | Met | 40 bits; five wrong tries end a session; sessions are capped per address and in total; `submitToken` is in the `auth_sensitive` tier; the code is compared in constant time. | `include/merovingian/homeserver/PasswordReset.hpp` (`password_reset_max_token_attempts`). Tests: `tests/integration/test_email_push_flow.cpp` (as for 1.3.2); `tests/integration/test_password_reset_address_throttle_flow.cpp` |

### 2. Session management

| CASA | ASVS 4.0.3 | Requirement | Status | How it is met | Evidence |
|---|---|---|---|---|---|
| 2.1.1 | 3.1.1 | No password or session token in a URL; an API lets clients keep them out of URLs. | Met | Every token can be sent in the `Authorization` header, and no route needs one in the URL. The Matrix specification still requires a homeserver to accept a deprecated `access_token` query parameter, so the server accepts it, but strips it from the target before routing, rate-limit keys and logs (ADR-0295). The query of every OAuth and account path is dropped from logs (ADR-0786). See [weaknesses](#weaknesses-that-do-not-fail-casa). | `src/homeserver/HttpServer.cpp` (`build_local_request`, `without_query_access_token`); `src/observability/Observability.cpp` (`sanitized_http_target`). Tests: `tests/integration/test_http_server_listener_flow.cpp` "merovingian-server accepts an access token in the query string as well as in the Authorization header"; `tests/unit/test_observability.cpp` |
| 2.2.1 | 3.3.1 | Logout and expiry end every stateful token, refresh tokens included. | Met | `/logout` revokes the device's access and refresh tokens and deletes the device; `/logout/all` revokes every credential, OAuth session and OpenID token; a reused refresh token revokes its session (ADR-0074); OAuth revocation ends both tokens. | `src/homeserver/AuthService.cpp` (`logout_local_user`, `logout_all_local_user`, `refresh_local_session`). Tests: `tests/integration/test_homeserver_auth_service_flow.cpp` "logout_local_user revokes the device's refresh token, not just the access token"; `tests/conformance/test_client_server_conformance.cpp` "Presenting a retired refresh token revokes the session"; `tests/conformance/test_oauth_token_conformance.cpp` "Token revocation revokes both tokens of the session" |
| 2.2.2 | 3.3.3 | After a password change or reset, other sessions can be ended (or are by default). | Met | Change and reset end every other session by default (`logout_devices` defaults to true); a reset or an account-page change ends all of them, refresh tokens, OAuth sessions and OpenID tokens included. | `src/homeserver/AuthService.cpp` (`change_local_user_password`, `replace_password_without_device`). Tests: `tests/conformance/test_client_server_conformance.cpp`; `tests/integration/test_oauth_account_pages_flow.cpp` |
| 2.2.3 | 3.3.2 | A stateless token that cannot be revoked expires within 24 hours. | Met | Access, refresh, login, OpenID and OAuth tokens are opaque and kept on the server, so they can be revoked. LiveKit tokens are signed and live 60 to 3600 seconds. **TURN credentials** from `server.turn.shared_secret_file` are stateless HMACs that cannot be revoked; their lifetime, `server.turn.ttl_seconds`, defaults to 86400, and config validation refuses a value above 86400 (`max_turn_credential_ttl_seconds`) in every TURN mode, so a TURN credential expires within 24 hours of being issued. | `src/crypto/LiveKitToken.cpp`; `src/homeserver/TurnCredentials.cpp` (`make_turn_credentials`); `src/config/Config.cpp` (`validate`, `server.turn.ttl_seconds`); `include/merovingian/config/Config.hpp` (`max_turn_credential_ttl_seconds`). Tests: `tests/unit/test_crypto_livekit_token.cpp`; `tests/unit/test_config_turn_ttl.cpp` "server.turn.ttl_seconds accepts a lifetime of up to 24 hours" and "server.turn.ttl_seconds refuses a lifetime longer than 24 hours" |
| 2.3.1 | 3.4.1 | A session cookie has `Secure`. | Met | `core::host_cookie` is the only writer of `Set-Cookie`. It always adds `Secure; HttpOnly; SameSite` and `Path=/`, and refuses a name without the `__Host-` prefix. | `src/core/HostCookie.cpp` (`host_cookie`). Test: `tests/unit/test_core_host_cookie.cpp` "A host cookie carries every attribute that keeps it to this host" |
| 2.3.2 | 3.4.2 | A session cookie has `HttpOnly`. | Met | As for 2.3.1. | As for 2.3.1; `tests/integration/test_oauth_authorization_flow.cpp` |
| 2.3.3 | 3.5.2 | Session tokens are made at sign-in, not static API secrets. | Met | Access and refresh tokens are 32 random bytes made at each sign-in, stored as a keyed BLAKE2b hash. The application service `as_token` and `hs_token` are static because the Matrix Application Service API defines them so; they are held in `SecretBuffer` and compared in constant time. | `src/homeserver/AuthService.cpp` (`token_secret_bytes`); `src/appservice/Registration.cpp`. Test: `tests/unit/test_auth.cpp` "Auth access token hashing produces versioned hashes" |
| 2.3.4 | 3.5.3 | A stateless token is signed against tampering, replay and key substitution. | Met | LiveKit tokens are HS256 under the operator's key, with `exp` and `nbf`; the verifier ignores the token's own `alg`. The sliding sync `pos` is a keyed hash checked in constant time (ADR-0866). | `src/crypto/LiveKitToken.cpp` (`verify_hs256_token`). Tests: `tests/unit/test_crypto_livekit_token.cpp` "The verifier refuses a token that is altered, malformed or under another key" |
| 2.4.1 | 3.7.1 | A sensitive change needs a full session or re-authentication. | Met | Password change, deactivation, adding a 3PID, deleting devices and replacing a cross-signing key need the password through user-interactive authentication; an OAuth session is refused or must approve through the `m.oauth` stage. The account page asks for the current password to change it and to deactivate. | `src/homeserver/AuthService.cpp` (`verify_local_user_password`); `src/homeserver/AccountPage.cpp`. Tests: `tests/conformance/test_client_server_conformance.cpp` "POST /account/password without auth returns 401 UIA challenge", "POST /account/deactivate challenges with UIA before deactivating"; `tests/integration/test_oauth_token_flow.cpp` |

### 3. Access control

| CASA | ASVS 4.0.3 | Requirement | Status | How it is met | Evidence |
|---|---|---|---|---|---|
| 3.1.1 | 4.1.1 | Least-privilege access rules are enforced on the server. | Met | Room actions follow the room version's auth rules and power levels; operator routes need an unlocked, unsuspended administrator and refuse application-service masquerade; namespaces match whole identifiers; the federation worker holds no signing key and main refuses its signing requests. | `src/homeserver/AuthService.cpp` (`require_admin`); `src/homeserver/RoomPower.cpp`; `src/crypto/RefusingEd25519Provider.cpp`; `src/homeserver/WorkerPool.cpp`. Tests: `tests/integration/test_operator_admin_flow.cpp` "Operator routes refuse callers before they reveal anything about an account"; `tests/unit/test_crypto.cpp` "The refusing Ed25519 provider never produces a signature"; `tests/conformance/test_event_auth_rules.cpp` |
| 3.1.2 | 4.1.2 | Users cannot change the attributes access control relies on. | Met | The administrator flag is set only by the operator's `--bootstrap-admin`; registration never grants it. Power levels change only through the auth rules. | `src/homeserver/AuthService.cpp` (`bootstrap_admin_user`). Tests: `tests/integration/test_review_regressions_flow.cpp` "Public registration enforces configured token policy and never bootstraps admin"; `tests/conformance/test_event_auth_rules.cpp` "Auth rules reject power level changes that elevate a user above the sender's own level" |
| 3.1.3 | 4.1.5 | Access control fails closed, also on an exception. | Met | An exception that escapes a handler is answered 500 and grants nothing (ADR-0803); an unknown route is answered 404 before authentication; a malformed namespace pattern matches nothing. | `src/homeserver/ClientServerRuntime.cpp` (`handle_client_server_request`). Test: `tests/integration/test_request_exception_flow.cpp` "An exception a client-server handler lets escape is answered with a 500" |
| 3.1.4 | 4.2.1 | Records cannot be read, changed or deleted through another user's identifier (IDOR). | Met | Devices, account data, pushers, delayed events and key signatures are looked up under the authenticated user; another user's record gets the same answer as an unknown one. Media can be removed only through the operator routes. | Tests: `tests/integration/test_oauth_account_pages_flow.cpp` "The account page lists and signs out only the user's own devices, as DELETE /devices does"; `tests/conformance/test_account_data_conformance.cpp` "room account data refuses bad bodies, invalid room IDs and other users"; `tests/integration/test_delayed_events_routes_flow.cpp` "An unknown delay ID and another user's get the same 404 on every management and lookup route"; `tests/unit/test_federation_key_signatures.cpp` "An uploader cannot publish a signature under another user's name" |
| 3.1.5 | 4.2.2 | Authenticated actions resist CSRF; unauthenticated ones resist CSRF or automation. | Met | The Matrix API takes bearer tokens, which a browser does not send on its own. The OAuth and account pages accept a form post only from this server's origin (a repeated header counts as absent), with a `__Host-` cookie and, on the account page, the session's form token. Unauthenticated routes are rate-limited, and registration needs a token that an administrator minted and that expires within 48 hours (ADR-0886). | `src/oauth/FormPostOrigin.cpp` (`form_post_origin_is_accepted`). Tests: `tests/unit/test_oauth_form_post_origin.cpp` "A form post is accepted only from this server's own origin"; `tests/integration/test_oauth_account_pages_flow.cpp` "A form post of the account page needs this server's origin, the cookie and the session's form token" |
| 3.1.6 | 4.3.2 | Directory browsing is off. | By design | The server serves no files from disk. Media is stored in the database and served by media ID, and an ID with `/`, `..` or a space is refused. | `src/media/Security.cpp` (`media_id_is_valid`). Test: `tests/integration/test_media_repository_security.cpp` "Media download and thumbnail routes reject path traversal and embedded spaces in the media ID" |
| 3.2.1 | none (CASA's own) | OAuth uses only the authorisation-code flow with PKCE, never implicit or password grants. | Met | The token endpoint accepts only `authorization_code`, `refresh_token` and, when enabled, `device_code`; authorisation accepts only `response_type=code` with an S256 challenge; clients are public and a client secret is refused. The legacy Matrix `/login` is not an OAuth grant; `server.oauth.legacy_api_enabled` controls it. | `src/homeserver/OAuthTokenEndpoint.cpp`; `src/homeserver/OAuthAuthorization.cpp`; `src/oauth/Pkce.cpp`. Tests: `tests/integration/test_oauth_token_flow.cpp` "The token endpoint refuses malformed requests and client credentials"; `tests/conformance/test_oauth_authorization_conformance.cpp` "An authorisation request without an S256 code challenge is refused" |
| 3.2.2 | none (CASA's own) | OAuth validates `redirect_uri` and `state`. | Met | A redirect URI must match a registered one byte for byte (only a native loopback URI's port may differ); every address is read by the strict URI reader; nothing is redirected before the client and URI are validated; `state` is length-capped and returned unchanged; the code is bound to its redirect URI. | `src/oauth/RedirectUriRules.cpp` (`match_redirect_uri`). Tests: `tests/unit/test_oauth_redirect_uri.cpp` "An authorisation request's redirect_uri must match a registered one exactly", "The URI reader refuses hostile and ambiguous forms"; `tests/integration/test_oauth_authorization_flow.cpp` |
| 3.3.1 | 4.3.1 | Administrative interfaces need multi-factor authentication. | Gap | **No multi-factor authentication exists.** `/_merovingian/admin/*` and the Matrix admin routes take an ordinary access token of a user with the administrator flag, on the client listener. Mitigations: administrator routes are rate-limited, audited, refuse masquerade and refuse a locked or suspended administrator. `admin_surface_is_safe` describes a loopback-only policy that no code enforces ([G3](#gaps)). | `src/observability/Observability.cpp` (`admin_routes`, `admin_surface_is_safe`); `src/homeserver/AuthService.cpp` (`require_admin`). Test: `tests/integration/test_operator_admin_flow.cpp` "A locked or suspended administrator cannot use the operator routes" |

### 4. Communications

| CASA | ASVS 4.0.3 | Requirement | Status | How it is met | Evidence |
|---|---|---|---|---|---|
| 4.1.1 | 9.1.1, 9.1.2, 9.1.3 | TLS on every connection, TLS 1.2 or later, strong ciphers only (CASA: NIST SP 800-52r2). | Met | **TLS 1.3 on every connection**, beyond CASA's TLS 1.2 ([ADR-0880](adr/0880-tls-1-3-is-the-minimum-on-every-connection.md)), pinned in each client's code ([ADR-0882](adr/0882-the-tls-1-3-floor-is-pinned-in-code-and-tls-1-3-suites-are-the-librarys.md)); no setting lowers it. **Inbound:** the listener refuses anything older than TLS 1.3, with no compression or renegotiation; its TLS 1.3 suites are OpenSSL's defaults, every one AEAD with forward secrecy, and its TLS 1.2 list of forward-secret AEAD suites stays as a second line. A cleartext listener is refused unless it is on loopback behind a declared reverse proxy, which then terminates TLS. **Outbound:** the shared outbound client (federation, push, identity, application services, LiveKit, URL previews) and SMTP pin `CURL_SSLVERSION_TLSv1_3` and send nothing if the pin fails; certificates are always verified; every PostgreSQL connection carries `ssl_min_protocol_version=TLSv1.3`, a connection string that sets another floor or ceiling is refused, and remote PostgreSQL must use `verify-full`. **Cleartext** stays only where ADR-0880 lists it, each path local or carrying no credential: a loopback listener behind a proxy, SMTP to a loopback IP literal without credentials, application services at a loopback IP literal or a listed local host (the owner's local-backend exemption, [ADR-0881](adr/0881-cleartext-application-service-hosts-stay-for-local-backends-only.md)), LiveKit's room service at a loopback IP literal, `http` URL previews, and PostgreSQL on a local socket or loopback. | `src/homeserver/Tls.cpp` (`make_tls_server_context`); `src/config/Config.cpp` (`is_safe_cleartext_listener`); `src/http/OutboundClient.cpp` (`configure_security_options`); `src/email/SmtpClient.cpp` (`configure_session`); `src/database/PostgresqlStore.cpp` (`validate_postgresql_conninfo`, `postgresql_connection_parameters`). Tests: `tests/unit/test_http_connection_guard.cpp` "A TLS listener refuses a TLS 1.0, 1.1 or 1.2 handshake and completes a TLS 1.3 one", "TLS server context excludes non-forward-secret cipher suites"; `tests/integration/test_federation_outbound_flow.cpp` "OutboundClient refuses a peer that speaks only TLS 1.2, even with a forward-secret AEAD suite", "OutboundClient refuses a peer that speaks only TLS 1.1", "OutboundClient completes a request to a peer that speaks only TLS 1.3"; `tests/integration/test_email_push_flow.cpp` "A relay that offers only TLS 1.2 is not sent mail"; `tests/unit/test_postgresql_security_policy.cpp` "PostgreSQL connection options that lower the TLS 1.3 floor are refused", "Every PostgreSQL connection is opened with ssl_min_protocol_version TLSv1.3", "Remote PostgreSQL requires authenticated TLS across every destination"; `tests/unit/test_config_defaults.cpp` "Config validation rejects public cleartext listeners" |
| 4.1.2 | 9.2.1 | Connections use trusted certificates. | Met | Every outbound TLS connection verifies the peer and the host name, and fails closed when it cannot; no setting turns this off. Federation settings that would skip TLS or signature checks are refused at validation. | `src/http/OutboundClient.cpp` (`configure_security_options`). Tests: `tests/integration/test_federation_outbound_flow.cpp` "OutboundClient rejects an untrusted self-signed certificate", "OutboundClient rejects a TLS handshake whose certificate hostname does not match the URL" |
| 4.1.3 | 6.2.5 | No weak cryptography protects confidential data. | Met | libsodium for Ed25519, BLAKE2b, secretbox, secretstream and Argon2id, called only inside the crypto boundary (`scripts/reject-unsafe.sh`). SHA-256 only where a protocol names it. No MD5, DES, RC4 or ECB. HMAC-SHA1 is used only for TURN passwords, because coturn's REST API defines it (ADR-0480); HMAC-SHA1 is not a broken construction. | `src/crypto/`; `scripts/reject-unsafe.sh`; `src/crypto/HmacSha1.cpp`. Tests: `tests/unit/test_turn_shared_secret.cpp` "hmac_sha1 matches the RFC 2202 vectors"; `tests/unit/test_crypto.cpp` |
| 4.1.4 | 6.2.1 | Cryptographic modules fail securely, with no padding oracle. | Met | Only authenticated encryption: secretbox and XChaCha20-Poly1305 secretstream. A failed MAC or short input returns no plaintext and no detail. No CBC mode exists. The master key refuses to load if it cannot be locked in memory. | `src/crypto/SecretBox.cpp` (`secret_box_decrypt`); `src/crypto/IpcStreamCipher.cpp`. Tests: `tests/unit/test_crypto.cpp` "SecretBox fails closed when ciphertext is tampered", "Master key material is refused when it cannot be locked into memory"; `tests/unit/test_ipc_stream_cipher.cpp` |

### 5. Data validation and sanitisation

| CASA | ASVS 4.0.3 | Requirement | Status | How it is met | Evidence |
|---|---|---|---|---|---|
| 5.1.1 | 5.1.1 | HTTP parameter pollution is handled. | Met | Each reader has one defined rule: a named query parameter is read from its first occurrence; form bodies, cookies and the delayed- and sticky-event parameters refuse a repeat; a repeated `Origin`, `Sec-Fetch-Site` or `Cookie` counts as absent; a conflicting `Content-Length` and any `Transfer-Encoding` are refused; JSON with a duplicate key is refused. | `src/core/QueryParams.cpp`; `src/core/FormFields.cpp`; `src/http/Request.cpp`; `src/canonicaljson/Parser.cpp`. Tests: `tests/unit/test_query_params.cpp` "A single named query parameter is read from its first occurrence and decoded"; `tests/unit/test_core_form_fields.cpp` "A malformed form body is refused whole"; `tests/unit/test_http_request.cpp` "HTTP request head parser rejects duplicate mismatched content length"; `tests/unit/test_canonicaljson_limits.cpp` |
| 5.1.2 | 5.1.5 | Redirects go only to allowed addresses, or the user is warned. | Met | OAuth redirects go only to a matched registered URI; an OAuth hand-off goes only to an allowed target, re-checked at every step and confirmed by the user on a page that names it; the legacy SSO redirect must be on the operator's allowlist; the outbound client never follows a redirect. | `src/oauth/RedirectUriRules.cpp`; `src/oauth/HandOffRedirect.cpp`; `src/homeserver/AuthService.cpp` (`redirect_url_is_allowed`). Tests: `tests/unit/test_oauth_hand_off_redirect.cpp` "Any other address is refused as a hand-off target"; `tests/integration/test_client_server_endpoints_flow.cpp` "GET /login/sso/redirect rejects a redirectUrl outside the operator allowlist" |
| 5.1.3 | 5.2.4 | No `eval` or dynamic code execution on user input. | By design | C++ with no script engine and no dynamic loading of code. The only regular expressions are the operator's application-service namespaces, matched against input of at most 255 bytes; push rules match globs without regular expressions. | `src/appservice/Namespace.cpp`. Test: `tests/unit/test_appservice_registration.cpp` "A namespace matches an identifier of at most 255 bytes, and no longer one" |
| 5.1.4 | 5.2.5 | No template injection. | By design | No template engine. HTML is built only by `oauth::Page` from escaped `HtmlText` or compile-time text; emails carry only a count, the server name or a reset code from a fixed alphabet. | `src/oauth/HtmlText.cpp`; `src/email/NotificationEmail.cpp`. Tests: `tests/unit/test_oauth_page.cpp` "Hostile text in every slot of a page stays text"; `tests/unit/test_email.cpp` "A notification email reports an unread count and nothing a user was sent" |
| 5.1.5 | 5.2.6 | Server-side request forgery is prevented. | Met | Every destination a user or remote server can influence (federation, push gateways, identity servers, URL previews, remote media) is resolved, checked against built-in private, loopback, link-local and metadata ranges and pinned, so the client never resolves the name again; redirects are not followed except by the URL-preview fetcher, which checks every hop. Destinations only the operator configures (application services, LiveKit, the policy server, SMTP) are trusted by design. | `src/federation/Security.cpp` (`ip_address_is_private_or_loopback`); `src/http/OutboundClient.cpp`; `src/homeserver/UrlPreviewService.cpp`. Tests: `tests/integration/test_url_preview_flow.cpp` "URL previews refuse private, loopback, link-local and metadata destinations"; `tests/unit/test_push_gateway_client.cpp` "PushGatewayClient::notify fails closed on attacker-influenced private gateway destinations"; `tests/integration/test_federation_outbound_flow.cpp` "OutboundClient refuses to follow a 3xx redirect from a federation peer" |
| 5.1.6 | 5.3.10 | No XPath or XML injection. | Not applicable | The server parses no XML. The URL-preview reader extracts only `og:` metadata and the title from HTML with a bounded scanner. A change that adds an XML parser makes this row untrue. | `src/media/UrlPreview.cpp`; `tests/fuzz/` |
| 5.1.7 | 5.3.3 | Output is escaped for its context against reflected, stored and DOM XSS. | Met | Pages escape every inserted value and carry a CSP of `default-src 'none'` with no script; every response carries `nosniff`; media is served with a sandbox CSP and as an attachment unless its type is on the inline-safe list; response headers refuse CR and LF. | `src/oauth/PageHeaders.cpp`; `src/media/Security.cpp` (`media_content_disposition`); `src/http/ResponseHead.cpp`. Tests: `tests/unit/test_oauth_page.cpp` "The page headers allow exactly the fixed style block by its hash"; `tests/integration/test_client_server_endpoints_flow.cpp` "CORS header injection is rejected and every response carries nosniff" |
| 5.1.8 | 5.3.4 | No database injection. | Met | Every query is a prepared statement with bound parameters; statement validation refuses `;`, comments, NUL and a parameter-count mismatch. The only built SQL uses fixed identifiers. | `src/database/PreparedStatement.cpp` (`prepared_statement_is_valid`). Test: `tests/unit/test_database_persistence.cpp` "Database statement validation enforces prepared statement shape" |
| 5.1.9 | 5.3.8 | No OS command injection. | By design | No shell is ever run. The two workers are started with `posix_spawn` or `fexecve` and a fixed argument vector, and their seccomp profiles deny `execve`. Nothing read at run time can skip the main process's seccomp filter or runtime controls (ADR-0884). | `src/homeserver/WorkerSupervisor.cpp`; `src/media/Thumbnailer.cpp`. Test: `tests/unit/test_media_security.cpp` "Sandboxed media worker plans require hardened isolation controls" |
| 5.1.10 | 5.3.9 | No local or remote file inclusion. | By design | No file path comes from a request: media is in the database, and every path is operator configuration. A media ID with traversal is refused. | `src/media/Security.cpp`; `src/core/QueryParams.cpp`. Test: as for 3.1.6 |
| 5.2.1 | 12.2.1 | Uploads are limited to expected types and never executed. | Met | Size cap; empty upload refused; the type is sniffed from the bytes and must match the declared one or the item is quarantined; the allow-list applies to the sniffed type; optional malware scan that fails closed; images decoded only in the sandboxed thumbnail worker; served as described in 5.1.7. | `src/media/Security.cpp` (`evaluate_media_upload`); `src/media/DecoderHardening.cpp`. Tests: `tests/unit/test_media_security.cpp` "Media upload policy enforces size, MIME, sniffing, scanner, quarantine, and hash requirements", "sniff_mime_type identifies content by magic bytes, not by label" |

### 6. Configuration

| CASA | ASVS 4.0.3 | Requirement | Status | How it is met | Evidence |
|---|---|---|---|---|---|
| 6.1.1 | 14.2.1 | No component with a known exploitable vulnerability (CASA: none at CVSS 7.0 or above). | Met | `scripts/check_dependency_advisories.py` looks up every shipped Meson wrap (curl, SQLite, yyjson) at its pinned release in OSV, and fails at CVSS 7.0 or above, fixed upstream or not; an advisory that neither it nor a record of the same flaw scores counts as 7.0 or above. It runs on every push, pull request, merge-queue entry and weekly. The static Linux job also checks the Alpine libraries the tarball links (musl, libstdc++, OpenSSL, libsodium, libpq, zlib) before it builds, failing on an advisory Alpine has fixed or whose range ends only at `last_affected` or a finite `limit`. It refuses to pass when OSV cannot be reached or no longer indexes a source. An exception needs a reason, a recorded date not in the future and a review date at most 180 days later; any exception past its date fails the check, matched or not, and excepts nothing (ADR-0883). Grype fails on a fixed high advisory in the manifest dependencies Syft finds (Python, GitHub Actions); dependency review fails a pull request that adds one; wraps are pinned by hash; a failed scheduled run opens an issue. The distribution packages link the operator's system libraries dynamically, which the distribution updates; see [weaknesses](#weaknesses-that-do-not-fail-casa). | `scripts/check_dependency_advisories.py`; `.github/dependency-advisory-exceptions.json`; `.github/workflows/dependency-vulnerability-triage.yml` (`library-advisories`, `report-scheduled-failure`); `.github/workflows/packages.yml` (`static-linux-fallback`); `.github/dependency-review-config.yml`; `scripts/verify-wrap-pins.sh`; `scripts/generate_sbom.py`. Tests: `tests/tooling/test_check_dependency_advisories.py` "test_a_known_vulnerable_pinned_curl_fails_the_check", "test_an_unscored_advisory_fails_closed", "test_an_unscored_copy_of_a_rated_advisory_takes_the_rating", "test_an_exception_past_its_review_date_fails", "test_an_expired_exception_fails_even_when_it_matches_no_advisory", "test_a_live_alias_exception_does_not_hide_an_expired_one", "test_a_source_that_no_longer_indexes_a_wrap_is_refused"; `tests/tooling/test_security_workflows.py` "test_dependency_triage_checks_the_shipped_wraps_on_every_event", "test_the_static_tarball_checks_every_library_it_links", "test_a_failed_scheduled_scan_opens_an_issue"; `tests/tooling/test_generate_sbom.py` |
| 6.2.1 | 14.3.2 | Debug modes are off in production. | Met | Release packages are built `--buildtype=release`; an unoptimised build fails its startup self-check; debug logging needs an explicit flag and stays redacted; an escaped exception is answered 500 without its text; there is no debug route. Nothing read at run time turns the runtime hardening plan off: no production source reads an opt-out, `merovingian-server` always applies its runtime controls, and only the test executables leave their own process unhardened, through a seam no production code calls and that `run_server` refuses to start with ([ADR-0884](adr/0884-only-a-test-executable-can-leave-its-process-unhardened.md)). The packaged-binary gate boots the server with the old `MEROVINGIAN_TEST_DISABLE_HARDENING=1` set and requires every check enabled. | `src/main.cpp` (`run_server`); `src/homeserver/HomeserverRuntime.cpp` (`start_runtime`); `src/homeserver/TestOnlyProcessHardening.cpp` (`server_start_refused_for_unhardened_process`); `tests/support/UnhardenedTestProcess.cpp`; `scripts/check-startup-hardening-gate.sh`; `meson.build`. Tests: `tests/tooling/test_hardening_opt_out.py`; `tests/unit/test_test_only_process_hardening.cpp` "merovingian-server refuses to start, at CRITICAL, in a process left unhardened for tests"; `tests/tooling/test_startup_hardening_gate.py` "test_boots_the_server_with_the_old_hardening_opt_out_set"; `tests/integration/test_server_startup_hardening_flow.cpp` "merovingian-server either starts under full platform hardening or refuses to start when hardening cannot be enabled, whatever MEROVINGIAN_TEST_DISABLE_HARDENING says" |
| 6.3.1 | 14.5.2 | The `Origin` header is not used for authentication or access control. | Met | `Origin` and `Sec-Fetch-Site` are read only as a CSRF pre-filter on page form posts, always followed by the cookie, the form token or the password; elsewhere `Origin` only selects CORS headers. A wildcard origin with credentials is refused at validation. | `src/oauth/FormPostOrigin.cpp`; `src/config/Config.cpp`. Tests: as for 3.1.5 |
| 6.4.1 | 10.3.3 | No subdomain takeover. | Owner | The project runs no custom domain: the documentation is served from `omg-software.github.io` with no `CNAME`, and the code is on GitHub. The domains a deployment uses, and their DNS, belong to its operator. | `mkdocs.yml`; `.github/workflows/pages.yml` |
| 6.5.1 | 7.1.1 | Credentials and payment details are never logged; tokens only hashed. | Met | Every log line passes `redact_log_message`; structured values whose key names a secret are redacted; request targets are logged without token parameters, and OAuth and account paths without their query; outbound URLs without their query. Tokens are redacted entirely, which is stricter than hashing. The server handles no payment data. | `src/observability/Observability.cpp` (`redact_log_value`, `redact_log_message`, `sanitized_http_target`). Tests: `tests/unit/test_observability.cpp` "redact_log_message redacts key=value tokens carrying secret markers in freeform text", "Sanitized HTTP targets redact a bare 'token' query parameter" |
| 6.6.1 | 8.2.3 | Browser storage is cleared at logout. | Met | The only browser state is two `__Host-` cookies. Account-page sign-out ends the session on the server and deletes the cookie with `Max-Age=0`; the OAuth cookie holds no session and lives 10 minutes. Pages run no script, so they keep nothing in local or session storage, and are sent with `no-store`. | `src/core/HostCookie.cpp` (`host_cookie_deletion`); `src/oauth/PageHeaders.cpp`. Test: `tests/integration/test_oauth_account_pages_flow.cpp` "An account-page session ends after 15 minutes and on sign-out" |
| 6.7.1 | 6.4.1 | Server-side secrets are stored securely (CASA: a documented access policy, secure storage, access logged or monitored). | Gap | Secret files must be regular, not symbolic links, owned by the server's user and mode `0400`; they are read into locked, zeroed memory. The signing key is encrypted at rest under the master key; access tokens and passwords are stored hashed; the process umask is `0077`. **But application-service registration files, which hold `as_token` and `hs_token`, are read without these checks**, and reads of secrets are not shown to be logged or monitored ([G7](#gaps)). | `src/platform/FileMetadataSupport.cpp` (`open_secure_secret_file`, `read_secure_secret_file`); `include/merovingian/core/SecretBuffer.hpp`; `src/appservice/Registration.cpp` (`load_registration_file`). Tests: `tests/integration/test_secret_file_validation_flow.cpp`; `tests/unit/test_file_metadata.cpp`; `tests/unit/test_secret_buffer.cpp` |

### 7. Webhook security

Merovingian is a webhook provider when it delivers to push gateways (an address a user's client supplies) and to
application services (an address the operator configures), and a webhook consumer for LiveKit's room events.

| CASA | ASVS 4.0.3 | Requirement | Status | How it is met | Evidence |
|---|---|---|---|---|---|
| 7.1.1 | none (CASA's own) | Webhooks travel only over HTTPS with TLS 1.2 or later. | Met | Every outbound delivery takes the TLS 1.3 floor of 4.1.1 (ADR-0880, ADR-0882). Push gateways must be `https`. LiveKit webhooks arrive on the client listener, under the inbound rules of 4.1.1. Application-service transactions go over `https`, or over `http` only to a loopback IP literal or a host in `appservice.allow_cleartext_hosts`; the owner keeps that switch for local backends only, under CASA 4.1.1's local-backend exemption, and the server logs each listed host at CRITICAL on every start ([ADR-0881](adr/0881-cleartext-application-service-hosts-stay-for-local-backends-only.md), refining ADR-0515). An application service's address comes only from the operator. | `src/push/PushGatewayClient.cpp` (`parse_push_gateway_url`); `src/appservice/CleartextPolicy.cpp`; `src/homeserver/HomeserverRuntime.cpp` (`appservice.cleartext_host_allowed`). Tests: `tests/integration/test_federation_outbound_flow.cpp` "OutboundClient refuses a peer that speaks only TLS 1.2, even with a forward-secret AEAD suite"; `tests/unit/test_appservice_client.cpp` "AppserviceClient refuses cleartext http to a host that is not permitted"; `tests/unit/test_config_appservice_cleartext_hosts.cpp`; `tests/integration/test_homeserver_weakened_settings_log_flow.cpp` "Each host listed in appservice.allow_cleartext_hosts is logged at CRITICAL on start" |
| 7.1.2 | none (CASA's own) | A webhook provider checks that the subscriber controls the address before delivering. | Met | An equivalent control, chosen by the owner because the Matrix Push Gateway API defines no handshake and no existing gateway would answer a challenge (ADR-0889): the operator lists the push gateway hosts it vouches for in `server.push.allowed_gateway_hosts` (default `matrix.org`, the default gateway of Element X on iOS and on Android with Firebase; an empty list refuses every http pusher). `POST /pushers/set` refuses a pusher naming any other host with `400 M_INVALID_PARAM`, and delivery checks the list again, so a pusher stored before its host was taken off the list is never resolved, sent to or retried. Hosts compare exactly, without the port: no subdomain, parent domain or address matches. A user still chooses the pushkey, which only the listed gateway interprets (see the [threat model](threat-model.md)). Application-service addresses come only from the operator. | `src/push/PushGatewayClient.cpp` (`push_gateway_host_is_allowed`, `PushGatewayClient::notify`); `src/homeserver/ClientServerRuntime.cpp` (`POST /pushers/set`); `src/config/Config.cpp` (`push_gateway_hosts_error`). Tests: `tests/conformance/test_push_notifications_conformance.cpp` "POST /pushers/set refuses an http pusher whose gateway host the operator has not allowed"; `tests/integration/test_push_delivery_flow.cpp` "a stored pusher whose gateway host the operator no longer allows is never contacted"; `tests/unit/test_push_gateway_client.cpp` "PushGatewayClient::notify refuses a gateway host the operator has not allowed, before any lookup"; `tests/unit/test_config_push_gateway_hosts.cpp` |
| 7.2.1 | none (CASA's own) | An inbound webhook is authenticated with HMAC-SHA256 or stronger. | Met | A LiveKit webhook must carry exactly one `Authorization` token, verified as HS256 (HMAC-SHA256) under the operator's key, whose `sha256` claim must match the body. An authentic event only prompts a check against LiveKit. | `src/homeserver/LiveKitDelegations.cpp` (`receive_livekit_webhook`); `src/crypto/LiveKitToken.cpp` (`verify_hs256_token`). Test: `tests/integration/test_livekit_delegation_flow.cpp` "A LiveKit webhook is believed only when LiveKit signed it, and then only prompts a check" |
| 7.2.2 | none (CASA's own) | Signature checks compare in constant time. | Met | The MAC, the issuer and the body hash are compared with `constant_time_equal`. | `src/crypto/LiveKitToken.cpp`; `src/crypto/ConstantTime.cpp`. Test: `tests/unit/test_crypto_livekit_token.cpp` "The verifier refuses a token that is altered, malformed or under another key" |
| 7.2.3 | none (CASA's own) | Inbound webhooks are protected against replay by a signed timestamp. | Met | The signed token's `exp` and `nbf` are checked; the event's `createdAt`, bound to the signature through the body hash, must be within five minutes; the last 1024 event IDs are remembered. | `src/homeserver/LiveKitDelegations.cpp`. Test: `tests/integration/test_livekit_delegation_flow.cpp` "A signed webhook that is replayed, stale, of another kind or for no delegation prompts no check", "The webhook remembers a bounded number of event IDs, the oldest forgotten first" |
| 7.3.1 | none (CASA's own) | A provider guards user-supplied callback addresses against SSRF. | Met | Push gateway addresses are resolved and filtered as in 5.1.5, and the federation private-range opt-in never applies to them (ADR-0231). Push is off by default. | `src/federation/CachedServerDiscovery.cpp` (`lookup_addresses_filtered`); `src/push/PushGatewayClient.cpp`. Test: `tests/unit/test_push_gateway_client.cpp` "PushGatewayClient::notify fails closed on attacker-influenced private gateway destinations" |
| 7.3.2 | none (CASA's own) | Webhook signing secrets are not in source code or version control. | Met | The LiveKit key is read from an owner-only file on each use; `hs_token` comes from the operator's registration files; a secret scan runs on every push and pull request and weekly over the full history. | `src/homeserver/LiveKitDelegations.cpp`; `.github/workflows/secret-scan.yml`. Test: `tests/tooling/test_security_workflows.py` |

## Code areas and the requirements they touch

Use this table to find the requirements a change touches. A change to an area touches every requirement in its
row, and also any requirement whose evidence names a file the change edits. Build, CI, packaging and documentation
changes are areas too.

| Area | CASA requirements it touches |
|---|---|
| `src/auth/` (passwords, tokens) | 1.1.1, 1.1.2, 1.1.3, 2.2.1, 2.2.2, 2.3.3, 2.4.1 |
| `src/homeserver/` sign-in, sessions, UIA, password reset (`AuthService`, `PasswordReset`, `ClientServerRuntime`) | 1.1.1, 1.1.2, 1.2.1, 1.3.1–1.3.4, 2.1.1, 2.2.1–2.2.3, 2.3.3, 2.4.1, 3.1.1–3.1.5 |
| `src/homeserver/` and `src/oauth/` OAuth and account pages | 2.1.1, 2.2.1, 2.2.2, 2.3.1, 2.3.2, 2.4.1, 3.1.4, 3.1.5, 3.2.1, 3.2.2, 5.1.1, 5.1.2, 5.1.4, 5.1.7, 6.3.1, 6.5.1, 6.6.1 |
| Operator and admin routes (`src/observability/` route table, `require_admin`) | 1.1.2, 3.1.1–3.1.4, 3.3.1, 6.5.1 |
| Room events, auth rules, power levels (`src/events/`, `src/rooms/`, `RoomPower`) | 3.1.1, 3.1.2, 3.1.3 |
| `src/appservice/` | 2.3.3, 3.1.1, 4.1.1, 5.1.3, 6.7.1, 7.1.1, 7.3.2 |
| `src/http/`, `src/net/` (server, request parsing, rate limits, outbound client) | 1.1.1, 2.1.1, 3.1.5, 4.1.1, 4.1.2, 5.1.1, 5.1.2, 5.1.5, 5.1.7, 7.1.1 |
| TLS and listeners (`src/homeserver/Tls.cpp`, listener config) | 4.1.1, 4.1.2, 7.1.1 |
| `src/federation/`, `src/federation_worker/`, `src/ipc/` | 3.1.1, 4.1.1, 4.1.2, 4.1.4, 5.1.5 |
| `src/push/`, `src/identity/` | 4.1.1, 5.1.5, 7.1.1, 7.1.2, 7.3.1 |
| `src/email/` | 1.3.1–1.3.4, 4.1.1, 5.1.4, 6.7.1 |
| `src/media/` and media routes | 3.1.4, 3.1.6, 5.1.5, 5.1.7, 5.1.10, 5.2.1 |
| LiveKit and TURN (`LiveKit*`, `TurnCredentials`, `src/crypto/LiveKitToken.cpp`) | 2.2.3, 2.3.4, 4.1.1, 6.7.1, 7.1.1, 7.2.1–7.2.3, 7.3.2 |
| `src/crypto/`, `src/core/SecretBuffer.cpp`, master and signing keys | 1.1.3, 2.3.4, 4.1.3, 4.1.4, 6.7.1, 7.2.2 |
| `src/database/`, `migrations/` | 1.1.2, 1.1.3, 2.2.1, 4.1.1, 5.1.8, 6.7.1 |
| `src/canonicaljson/`, `src/core/` (query, form, cookie, header parsing) | 2.3.1, 2.3.2, 5.1.1, 6.6.1 |
| `src/observability/` (logging, redaction, audit) | 2.1.1, 6.5.1, 6.7.1 |
| `src/config/`, `config/` examples, defaults and validation | 1.1.1, 1.2.1, 2.2.3, 4.1.1, 5.1.5, 5.2.1, 6.2.1, 6.3.1, 7.1.2, and every [switch](#switches-that-loosen-a-control) |
| `src/platform/`, `src/main.cpp`, hardening and sandboxing | 5.1.9, 6.2.1, 6.7.1 |
| `meson.build`, `meson.options`, `build.py`, `scripts/` | 4.1.3, 6.1.1, 6.2.1 |
| `subprojects/`, dependency changes, `requirements-*.txt` | 6.1.1, and every requirement the dependency implements (TLS: 4.1.1, 4.1.2; libsodium: 1.1.3, 4.1.3, 4.1.4) |
| `.github/workflows/`, CI and release | 6.1.1, 6.2.1, 7.3.2, and every requirement whose test the workflow runs |
| `packaging/` | 1.1.2, 1.2.1, 6.2.1, 6.7.1 |
| `tests/` | Every requirement whose evidence the test file is: a removed or weakened test is erosion |
| `docs/` and agent guidance | The requirements a document describes; the rules on this page, the security coding rules and the review procedure are controls in their own right |

## Gaps

Every Gap row above is listed here. Under [the CASA minimum](#the-casa-minimum) each is fixed before feature work.
These were found by the first assessment against CASA v2.1.1 (ADR-0879). Closed: G1 (requirement 1.1.2 is Met,
ADR-0886), G2 (requirement 2.2.3 is Met), G4 (ADR-0880, ADR-0881 and ADR-0882), G5 (ADR-0883), G6 (ADR-0884) and G8
(ADR-0889). The rest are open; a closed gap leaves the list, and its number is never reused.

| Gap | CASA | What is missing | What would close it |
|---|---|---|---|
| G3 | 3.3.1 | Administrator routes have no multi-factor authentication and are served on the public client listener; `admin_surface_is_safe` is not enforced. | Require a second factor for administrator access, or serve administrator routes only on a separate loopback or private listener and enforce `admin_surface_is_safe`; record the choice in an ADR. |
| G7 | 6.7.1 | Application-service registration files, which hold `as_token` and `hs_token`, are read without the owner-only, `0400`, no-symlink checks; reads of secrets are not shown to be logged or monitored. | Read registration files through the secure secret-file reader, with tests, and log each secret load; document the access policy in the user manual. |

## Weaknesses that do not fail CASA

These meet CASA as it is written, but they are weaker than the project's own standard or than the ASVS requirement
behind it. They are listed so that nothing is hidden. None may be made worse; closing one is welcome.

- `?access_token=` is accepted because the Matrix specification requires it (2.1.1). No setting refuses it.
- A password-reset code lives 15 minutes; ASVS 2.7.2 asks for 10 (CASA allows 7 days). A code can be redeemed from
  any session for the same address. No test covers its expiry in time.
- `security.access_token_lifetime_ms=0` and `security.refresh_token_lifetime_ms=0` turn token expiry off, and refresh
  rotation lets a session run without re-authentication.
- `client_rate_limits.*` caps only the window, not `max_requests`, so an operator can raise a limit until it no longer
  limits.
- `scripts/reject-unsafe.sh` does not ban `system`, `popen`, the `exec` family, `dlopen` or `std::regex`, and no tool
  catches SQL built from runtime strings; review is the only control.
- The log redactor's key markers do not match `as_token` or `hs_token`; their safety rests on call sites never logging
  them.
- No test sends a repeated `Origin` or `Cookie` header through `single_request_header`. The sync parameter parser
  takes the last of a repeated parameter, where every other reader takes the first or refuses.
- The administrator role is one flag, with no finer roles ([threat model](threat-model.md)).
- A legacy plaintext signing-key row is still accepted on read and only logged.
- The secret scan's configuration excludes all of `tests/`.
- The distribution packages (deb, rpm, BSD) link OpenSSL, libsodium, libpq, libcurl, libpng and libjpeg-turbo
  dynamically. The copy that runs is the operator's distribution's, kept current by its security updates, so the
  dependency check does not query the version a package was built against (ADR-0883).
- The Alpine libraries in a published static tarball are checked when it is built, not afterwards; an advisory
  published later shows only when the next tarball is built. The wraps are re-checked weekly.
- An advisory rated only by its source's own scale counts by that rating's CVSS band: curl rates its advisories
  itself and its `High` counts as 7.0. An advisory with no CVSS v3 score or rating fails the check until an
  exception or a score settles it.
- TLS 1.3's cipher suites are the TLS library's defaults (ADR-0882). A system-wide OpenSSL configuration could
  narrow them or enable `TLS_AES_128_CCM_8_SHA256`; NIST SP 800-52r2 allows every TLS 1.3 suite it can enable.
- `appservice.allow_cleartext_hosts` is limited to local backends by documentation and a CRITICAL log line, not by a
  check: the server cannot tell from a host name whether the route to it leaves the machine (ADR-0881).

## Switches that loosen a control

These exist today. Each is a deliberate, documented operator or test choice. Under
[the CASA minimum](#the-casa-minimum) none may be widened, and no new one may be added, without the owner's
agreement first.

| Switch | What it loosens | CASA |
|---|---|---|
| Meson option `hardening=false` | Drops compile and link hardening flags; the startup self-check and `scripts/check-elf-hardening.sh` catch it | 6.2.1 |
| `federation.worker.allow_without_landlock` | Runs the federation worker without Landlock; logged CRITICAL | 6.2.1 |
| `appservice.allow_cleartext_hosts` | Allows `http` and a cleartext `hs_token` to the listed hosts, for local backends only; each listed host is logged at CRITICAL on start (ADR-0515, ADR-0881) | 4.1.1, 7.1.1 |
| `server.push.allowed_gateway_hosts` | Each listed host is trusted to want this server's push notifications; the default is `matrix.org`. Added with the owner's agreement as the 7.1.2 control (ADR-0889); listing a host never opens a private address | 7.1.2 |
| `security.federation.allow_private_ip_ranges` | Opens RFC 1918 and ULA ranges to federation, never loopback or link-local, never push; logged CRITICAL | 5.1.5 |
| `server.email.require_tls=false` | Cleartext SMTP to a loopback relay with no credentials only | 4.1.1 |
| `listeners.*.reverse_proxy=true` with `tls=false` | Cleartext on a loopback listener behind a proxy that terminates TLS | 4.1.1 |
| `security.registration.allow_open_registration`, `security.registration.require_token=false` | Registration without a token; logged CRITICAL | 1.1.2, 3.1.5 |
| `security.password_policy.*` | A weaker password policy; logged CRITICAL | 1.1.1 |
| `security.login_throttle.*`, `client_rate_limits.*` | Higher sign-in and rate limits | 1.1.1, 1.3.4, 3.1.5 |
| `security.access_token_lifetime_ms=0`, `security.refresh_token_lifetime_ms=0` | No token expiry | 2.2.1 |
| `server.oauth.legacy_api_enabled` | Keeps the legacy password `/login` | 3.2.1 |
| `server.oauth.hand_off_redirect_allowlist` (empty) | A hand-off may go to any allowed form of target, still confirmed by the user | 5.1.2 |
| `security.media.allowed_mime_types`, `security.media.local_upload_policy=allow`, `security.media.enable_av_scanner=false` | Wider upload types; uploads accepted without a scanner verdict | 5.2.1 |
| `security.trust_safety.policy_server_allow_without_result` | Fails open when the policy server gives no decision | 3.1.3 |
| `server.cors.allowed_origins` | Which origins get CORS headers; `*` with credentials is refused | 6.3.1 |
| `MEROVINGIAN_SKIP_CHANGE_DOC_CHECK=1` (pre-commit) | Skips the local CHANGELOG and docs check; review still applies | none |

## Keeping this document current

- A pull request that touches a requirement updates its row in the same pull request: the status, how it is met and
  the evidence. A renamed or moved evidence file is renamed here.
- A pull request that closes a gap sets the row's status, removes the gap from the list and names the test that now
  proves it.
- When the App Defense Alliance publishes a new CASA version, the owner decides when to move to it. Until a new
  assessment is merged, version 2.1.1 stays the minimum, and `tests/tooling/test_casa_requirements.py` keeps its
  list of requirement numbers.
