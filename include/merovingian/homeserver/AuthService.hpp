// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/auth/AccountState.hpp"
#include "merovingian/config/RegistrationSecurityConfig.hpp"
#include "merovingian/config/SsoConfig.hpp"
#include "merovingian/homeserver/AccountCreationRequest.hpp"
#include "merovingian/homeserver/AccountSummary.hpp"
#include "merovingian/homeserver/AdminAuthResult.hpp"
#include "merovingian/homeserver/DeactivationAudit.hpp"
#include "merovingian/homeserver/HomeserverRuntime.hpp"
#include "merovingian/homeserver/LocalSession.hpp"
#include "merovingian/homeserver/OAuthGrantRequest.hpp"
#include "merovingian/homeserver/OpenidTokenIssueResult.hpp"
#include "merovingian/homeserver/OperationResult.hpp"
#include "merovingian/homeserver/PasswordLoginRequest.hpp"
#include "merovingian/homeserver/PasswordLoginVerification.hpp"
#include "merovingian/homeserver/PasswordVerificationResult.hpp"
#include "merovingian/homeserver/SessionRefreshResult.hpp"
#include "merovingian/homeserver/SsoRedirectResult.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace merovingian::homeserver
{

[[nodiscard]] auto register_local_user(HomeserverRuntime& runtime, std::string_view localpart,
                                       std::string_view password, std::string_view registration_token = {})
    -> OperationResult;
// Creates a password account and nothing else: no device, no token, no session (ADR-0783). The username checks POST
// /register makes after user-interactive auth (not valid: 400 M_INVALID_USERNAME; reserved: 400 M_USER_IN_USE; an
// application service's exclusive namespace or sender: 400 M_EXCLUSIVE), then every gate of register_local_user with
// `request.client_key` given to the registration policy. A refusal sets `status`, `reason` and, where the status
// cannot name it, `errcode`. POST /register calls it with "127.0.0.1". The caller holds runtime.mutex through a
// RequestLockScope.
[[nodiscard]] auto create_local_account(HomeserverRuntime& runtime, AccountCreationRequest const& request)
    -> OperationResult;
[[nodiscard]] auto bootstrap_admin_user(HomeserverRuntime& runtime, std::string_view localpart,
                                        std::string_view password) -> OperationResult;
// `display_name` is the client's `initial_device_display_name`, stored with a device this login creates (ignored for
// a known device) and empty when the client chose none: a device ID is never stored as a name (ADR-0472).
// `client_source` is the rate-limit client key of the caller
// (`rate_limit_client_key`, which honours server.trusted_proxies). Failed
// password logins are counted per (account, client_source) and per account;
// see docs/auth-identity.md "Failed-login throttle". An empty source is one
// shared bucket, which is what a caller with no transport (a test, the
// registration auto-login) gets.
[[nodiscard]] auto login_local_user(HomeserverRuntime& runtime, std::string_view user_id, std::string_view password,
                                    std::string_view device_id, bool with_ttl = false,
                                    std::string_view client_source = {}, std::string_view display_name = {})
    -> OperationResult;
// Grants a session for an already-authenticated `user_id` -- the second
// half of login_local_user (device-id validation, account lock/suspend
// gate, token issuance/persistence, session bookkeeping) without a password
// check. Shared by login_local_user itself and by the `m.login.token`
// exchange (POST /login after redeem_login_token has already established
// the caller's identity via a redeemed SSO login token).
[[nodiscard]] auto login_local_user_by_id(HomeserverRuntime& runtime, std::string_view user_id,
                                          std::string_view device_id, bool with_ttl = false,
                                          std::string_view display_name = {}) -> OperationResult;
// The full user ID a typed login identifier names: unchanged when it starts with `@`, else `@<identifier>:<server>`.
// POST /login and the OAuth 2.0 login page both normalise through it (ADR-0783).
[[nodiscard]] auto login_identifier_user_id(std::string_view server_name, std::string_view identifier) -> std::string;
// The password check POST /login makes, for a caller that wants no session (the OAuth 2.0 login page, ADR-0783), then
// the account-state gate. In order: the failed-login throttle (`throttled`), an Argon2id admission slot (`busy`), the
// stored hash or the dummy hash for an unknown user, the verification with runtime.mutex released, the re-validation
// that the user and its hash are unchanged (else `invalid_login`, counted as a failed attempt), then deactivated
// (`account_deactivated`) and locked (`invalid_login`); a suspended account is `verified`, as POST /login lets it log
// in (spec v1.19 "Account suspension"). Creates no device and no token. The caller holds
// runtime.mutex, published through a RequestLockScope as the request dispatchers publish it, exactly as for
// login_local_user: the verification releases it with RuntimeLockRelease and takes it back.
[[nodiscard]] auto verify_password_login(HomeserverRuntime& runtime, PasswordLoginRequest const& request)
    -> PasswordLoginVerification;
// The account-state gate verify_password_login ends with, for a user whose password was verified earlier (the OAuth 2.0
// consent page's approval, which may come minutes after the check): `verified` when the account exists and may log in,
// `account_deactivated`, or `invalid_login` for an unknown or locked account. Audits a refusal as login.rejected, as
// the login does. The caller holds runtime.mutex; makes no call that releases it.
[[nodiscard]] auto account_sign_in_gate(HomeserverRuntime& runtime, std::string_view user_id,
                                        std::string_view device_id) -> PasswordLoginVerification::Outcome;
// The credential stamp of `user_id` (ADR-0807): `oauth_secret_hash` of the stored password hash, 64 hex digits. Every
// password change, reset or deactivation writes a new stored hash with a fresh salt, so the stamp changes with it;
// the stamp names no password and cannot test a guess. An OAuth 2.0 sign-in records it when the password is verified
// or the account created, and every later step compares it (`user_credential_stamp_matches`). nullopt for an unknown
// user or a failed hash. The caller holds runtime.mutex; never logged, never sent.
[[nodiscard]] auto user_credential_stamp(HomeserverRuntime const& runtime, std::string_view user_id)
    -> std::optional<std::string>;
// Whether `stamp` is still `user_id`'s credential stamp, compared in constant time. False for an empty stamp, an
// unknown user or a failed hash, so a sign-in that recorded none never passes.
[[nodiscard]] auto user_credential_stamp_matches(HomeserverRuntime const& runtime, std::string_view user_id,
                                                 std::string_view stamp) -> bool;
// Application Service API (Matrix v1.19): see the .cpp definitions for the
// full spec citation. The caller MUST have already verified the presented
// as_token and that the target user_id/localpart is within the appservice's
// namespace (or is its own sender_localpart) before calling either of these
// — neither function re-derives that check itself.
[[nodiscard]] auto register_appservice_user(HomeserverRuntime& runtime, std::string_view localpart) -> OperationResult;
[[nodiscard]] auto login_appservice_user(HomeserverRuntime& runtime, std::string_view user_id,
                                         std::string_view device_id, std::string_view display_name = {})
    -> OperationResult;
[[nodiscard]] auto issue_refresh_token_for_session(HomeserverRuntime& runtime, std::string_view user_id,
                                                   std::string_view device_id) -> OperationResult;
// Rotates a refresh token (ADR-0074, ADR-0590). `oauth_client_id` says which API presents it (ADR-0793): nullopt for
// the legacy POST /refresh, which refuses a token of a device that has an `oauth_sessions` row; a client ID for the
// OAuth 2.0 token endpoint, which refuses a token of a device whose row does not name that client, or that has none.
// Either refusal is a 401 "refresh token rejected" decided before anything is rotated or revoked. An OAuth rotation's
// access token always expires (oauth::access_token_lifetime_ms, ADR-0791). Every other refusal and the lost-response
// retry are unchanged; a status of 500 or more is a server failure the client may retry.
[[nodiscard]] auto refresh_local_session(HomeserverRuntime& runtime, std::string_view refresh_token,
                                         std::optional<std::string_view> oauth_client_id = std::nullopt)
    -> SessionRefreshResult;
// The OAuth 2.0 authorization code grant's session (ADR-0792): every check login_local_user_by_id makes (the account
// exists and passes the account-state gate, the device ID is valid and not a cross-signing key ID, a new device fits
// under the device count), the same access token, a refresh token, and ONE transaction that writes the device (created
// with `request.display_name`, or kept when the user holds it), deletes the device's earlier tokens and OAuth session,
// and inserts the access row, the refresh row and the `oauth_sessions` row. Memory changes only after the commit. A
// refused check keeps the status POST /login would answer (4xx); a token the server could not make or a failed commit
// is 500 with nothing written. Audits `oauth.session.granted`. The caller holds runtime.mutex.
[[nodiscard]] auto grant_oauth_session(HomeserverRuntime& runtime, OAuthGrantRequest const& request)
    -> SessionRefreshResult;
// Ends the session of (`user_id`, `device_id`) as POST /logout does (P13, ADR-0491, ADR-0795): in one transaction
// `presented_access_hash` (may be empty) and every access and refresh token of the device are revoked, the store is
// checked, the in-memory sessions are marked, then the device is deleted (with its `oauth_sessions` row; a failure
// there is logged, the tokens stay revoked) and `audit_event` is audited. 500 when the revocation did not persist,
// with nothing marked, so the call can be retried. The caller holds runtime.mutex and announces the deleted device.
[[nodiscard]] auto end_device_session(HomeserverRuntime& runtime, std::string_view user_id, std::string_view device_id,
                                      std::string_view presented_access_hash, std::string_view audit_event)
    -> OperationResult;
// The session `token` authenticates, for OAuth 2.0 revocation (ADR-0795): a live access token (not revoked, not
// expired) or an unrevoked, unexpired refresh token, whichever it is, found through the digest indexes and confirmed in
// constant time. nullopt for anything else, an application service token included: none is held as a session. The
// session's `access_token_hash` is set only when `token` is an access token.
[[nodiscard]] auto revocable_session_of_token(HomeserverRuntime const& runtime, std::string_view token)
    -> std::optional<LocalSession>;
// True when `user_id` is a registered, not-deactivated local account. Identity
// assertion (Application Service API) must act only as such a user (AUTH-12):
// asserting an unregistered or deactivated user is refused with 403
// M_FORBIDDEN by the dispatcher, and authenticated_user/authenticated_session
// re-check it as defense in depth.
[[nodiscard]] auto asserted_user_is_active(HomeserverRuntime const& runtime, std::string_view user_id) -> bool;
[[nodiscard]] auto authenticated_user(HomeserverRuntime& runtime, std::string_view access_token)
    -> std::optional<std::string>;
[[nodiscard]] auto authenticated_session(HomeserverRuntime const& runtime, std::string_view access_token)
    -> std::optional<LocalSession>;
[[nodiscard]] auto authenticated_admin_user(HomeserverRuntime const& runtime, std::string_view access_token)
    -> std::optional<std::string>;
// G3 (ADR-0881): both admin gates hold only for a session that stepped up with the second factor
// (`admin_session_is_stepped_up`); `require_admin` then answers `Denial::second_factor_required`.
[[nodiscard]] auto require_admin(HomeserverRuntime& runtime, std::string_view access_token) -> AdminAuthResult;
// `require_admin` without the step-up: the administrator's own, unlocked, unsuspended token. Only the step-up route
// (`step_up_admin_session`) calls it; anything that acts with administrator authority calls `require_admin` or
// `authenticated_admin_user`.
[[nodiscard]] auto require_admin_identity(HomeserverRuntime& runtime, std::string_view access_token)
    -> AdminAuthResult;

// Returns the account state (active/locked/suspended) of a server-local user,
// or std::nullopt if the user is unknown. Used by the request-path moderation
// gate in the client-server dispatcher to enforce M_USER_LOCKED / M_USER_SUSPENDED
// per spec v1.19 without revoking the user's access tokens.
[[nodiscard]] auto account_state_for_user(HomeserverRuntime const& runtime, std::string_view user_id)
    -> std::optional<auth::AccountState>;
[[nodiscard]] auto logout_local_user(HomeserverRuntime& runtime, std::string_view access_token) -> OperationResult;
[[nodiscard]] auto logout_all_local_user(HomeserverRuntime& runtime, std::string_view access_token) -> OperationResult;

// Permanently deactivates the account owning `access_token`: marks the user
// deactivated, revokes every access and refresh token including the caller's
// own, and replaces the password hash with an unmatchable value. Irreversible --
// there is deliberately no reactivate counterpart. The caller must have
// completed UIA before calling this.
[[nodiscard]] auto deactivate_local_user(HomeserverRuntime& runtime, std::string_view access_token) -> OperationResult;

// The one deactivation, for `user_id` (see the definition). Call under runtime.mutex.
[[nodiscard]] auto deactivate_user_account(HomeserverRuntime& runtime, std::string_view user_id,
                                           DeactivationAudit const& audit) -> OperationResult;

// Sets both moderation flags of a server-local user: persists, then mirrors into the LocalUser, then audits
// `audit_event` (category admin) with `admin_id` as the actor. The one write behind the spec's lock and
// suspend endpoints and the operator accounts route. A failed write changes nothing in memory.
[[nodiscard]] auto set_local_user_moderation(HomeserverRuntime& runtime, std::string_view admin_id,
                                             std::string_view user_id, bool suspended, bool locked,
                                             std::string_view audit_event, std::string_view reason_code)
    -> OperationResult;
[[nodiscard]] auto local_account_summary(HomeserverRuntime const& runtime, std::string_view user_id)
    -> std::optional<AccountSummary>;
[[nodiscard]] auto delete_local_device(HomeserverRuntime& runtime, std::string_view user_id, std::string_view device_id)
    -> OperationResult;
[[nodiscard]] auto change_local_user_password(HomeserverRuntime& runtime, std::string_view access_token,
                                              std::string_view new_password, bool logout_devices = true)
    -> OperationResult;
// Sets a new password for `user_id` after the account's owner proved they hold an email address bound to it
// (POST /account/password with m.login.email.identity, ADR-0481). There is no calling device, so with
// `logout_devices` (the spec default) every access token, refresh token and pusher of the account goes; without it
// none does. Refuses a weak password (M_WEAK_PASSWORD), an Argon2id budget with no free slot (429) and an account
// that is no longer active.
[[nodiscard]] auto reset_local_user_password(HomeserverRuntime& runtime, std::string_view user_id,
                                             std::string_view new_password, bool logout_devices) -> OperationResult;
// Sets a new password for `user_id`, signed in to the account page with the current password re-verified (ADR-0798).
// The same change as `reset_local_user_password` with `logout_devices`, the client API's default: a page holds no
// device, so every access token, refresh token, OpenID token and pusher of the account goes, and no device is deleted.
// Audited as `auth.password_changed`. Like every password change, it ends the user's account-page sessions and any
// cross-signing reset approval.
[[nodiscard]] auto change_password_on_account_page(HomeserverRuntime& runtime, std::string_view user_id,
                                                   std::string_view new_password) -> OperationResult;
[[nodiscard]] auto verify_local_user_password(HomeserverRuntime& runtime, std::string_view access_token,
                                              std::string_view password) -> PasswordVerificationResult;
// Returns true when the presented access token exists in the session store but
// has expired naturally (not revoked). Used by the client-server auth gate to
// include soft_logout=true in the 401 body so clients use /refresh rather than
// clearing their session entirely (spec §5.7.2).
[[nodiscard]] auto access_token_is_soft_logout(HomeserverRuntime& runtime, std::string_view access_token) -> bool;

// Load the configured registration token from disk, Argon2id-hash it, and cache
// only the hash keyed by the file path. The plaintext token is zeroised after
// hashing. Returns std::nullopt when no token file is configured or it cannot be
// read/hashed. Exposed so the registration-token validity endpoint compares via
// the hash rather than holding the plaintext token on the request path.
[[nodiscard]] auto load_hashed_registration_token(config::RegistrationSecurityConfig const& registration)
    -> std::optional<std::string>;

// Mints a short-lived OpenID token for `user_id`. The token is stored in the
// dedicated `openid_tokens` table -- NEVER the access-token store -- so it
// cannot be used to authenticate ordinary client-server requests (see
// federation_openid_userinfo for the matching separation on the redeem
// side; docs/threat-model.md documents the token-confusion risk this
// prevents). The caller is responsible for verifying the path userId
// matches the authenticated caller before calling this: this function does
// not re-check identity, only that user_id is well-formed enough to hash
// and persist.
[[nodiscard]] auto request_openid_token(HomeserverRuntime& runtime, std::string_view user_id) -> OpenidTokenIssueResult;

// Redeems an OpenID token minted by request_openid_token, returning the
// owning Matrix user ID, or std::nullopt if the token is unknown, expired,
// or malformed. Used by `GET /_matrix/federation/v1/openid/userinfo`
// (Matrix v1.19 SS API §OpenID). Deliberately consults only the
// openid_tokens table -- an ordinary client-server access token is always
// rejected here, even if it happens to collide byte-for-byte, because the
// lookup never touches the access-token/session store.
[[nodiscard]] auto federation_openid_userinfo(HomeserverRuntime const& runtime, std::string_view openid_access_token)
    -> std::optional<std::string>;

// SSO login (Matrix v1.19 CS API §"Client login via SSO"). See
// docs/auth-identity.md for the full boundary: Merovingian routes and
// validates the redirect endpoints and the m.login.token exchange, but does
// not itself speak an external SSO protocol (CAS/SAML/OIDC) -- that lives
// behind the operator-configured `server.sso.authorization_url`.

// True when `server.sso.*` is complete enough to serve the SSO flow at
// all: enabled, with an authorization_url to redirect to, and at least one
// redirectUrl allowlist entry so the redirect endpoints are not
// unconditionally rejecting. Config-parse validation already enforces this
// invariant for anything read from disk (see config::validate_config), but
// both the `GET /login` flow advertisement and the redirect handlers below
// call this rather than re-deriving the condition, so the two paths cannot
// silently drift apart -- fail closed consistently rather than twice.
[[nodiscard]] auto sso_is_configured(config::SsoConfig const& sso) noexcept -> bool;

// Validates the request against `server.sso.*` and, on success, builds the
// URI the browser should be 302-redirected to. Fails closed (ok=false) when:
// SSO is disabled/misconfigured (`M_UNRECOGNIZED`, 404 -- the endpoint does
// not exist as far as the client can tell); `idp_id` is non-empty but not
// one of the configured identity providers (`M_NOT_FOUND`, 404, matching
// spec's documented response for an unrecognised IdP); or `redirect_url` is
// empty or not covered by `server.sso.redirect_url_allowlist`
// (`M_INVALID_PARAM`, 400) -- this last check is the control that prevents
// the endpoint from being an open redirect.
[[nodiscard]] auto sso_redirect_target(HomeserverRuntime const& runtime, std::string_view idp_id,
                                       std::string_view redirect_url, std::string_view action) -> SsoRedirectResult;

// Completes an SSO authentication for `user_id`: mints a short-lived,
// single-use login token (persisted in `login_tokens`, never
// `access_tokens` -- see PersistentLoginToken), and returns `value` set to
// the final `redirectUrl?loginToken=...` the browser should be sent to next
// (spec steps 4-5). This is the integration point an operator's external
// SSO adapter calls once it has verified the user's identity and mapped it
// to a local Matrix user id. `redirect_url` is re-validated against
// `server.sso.redirect_url_allowlist` (never trust a caller-supplied value
// across an integration boundary without re-checking it).
[[nodiscard]] auto complete_sso_login(HomeserverRuntime& runtime, std::string_view user_id,
                                      std::string_view redirect_url) -> OperationResult;

// Redeems a login token minted by complete_sso_login, for `POST /login`
// with `type: m.login.token` (spec step 6). Consumes the token so it cannot
// be redeemed twice, and returns the owning Matrix user id, or std::nullopt
// if the token is unknown, expired, or already used -- these are
// deliberately indistinguishable to the caller.
[[nodiscard]] auto redeem_login_token(HomeserverRuntime& runtime, std::string_view login_token)
    -> std::optional<std::string>;

} // namespace merovingian::homeserver
