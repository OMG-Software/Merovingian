Name:           merovingian
Version:        1.1.3
Release:        1%{?dist}
Summary:        Secure Matrix Protocol homeserver

License:        GPL-3.0-or-later
URL:            https://github.com/OMG-Software/Merovingian
Source0:        %{name}-%{version}.tar.gz

# OpenSUSE package names differ from Fedora/RHEL:
#   pkgconf replaces pkgconf-pkg-config
#   libopenssl-devel replaces openssl-devel
#   postgresql-devel replaces libpq-devel
#   libpng16-devel replaces libpng-devel
#   libjpeg8-devel provides turbojpeg.h and libturbojpeg.pc (Tumbleweed naming)
#   sqlite3-devel replaces sqlite-devel
#   ninja replaces ninja-build
# catch2 is omitted: tests are disabled (-Dbuild_tests=false).
BuildRequires:  clang
BuildRequires:  meson
BuildRequires:  ninja
BuildRequires:  pkgconf
BuildRequires:  git
BuildRequires:  libopenssl-devel
BuildRequires:  libsodium-devel
BuildRequires:  postgresql-devel
BuildRequires:  libpng16-devel
BuildRequires:  libjpeg8-devel
BuildRequires:  libcurl-devel
BuildRequires:  sqlite3-devel
BuildRequires:  perl
BuildRequires:  bison
BuildRequires:  flex
BuildRequires:  m4
BuildRequires:  systemd-rpm-macros

Requires:       libopenssl3
Requires:       libsodium23
Requires:       libpq5
Requires:       libcurl4
Requires:       libpng16-16
Requires:       libturbojpeg0

# OpenSUSE %optflags includes -D_FORTIFY_SOURCE=2; meson's hardening sets
# -D_FORTIFY_SOURCE=3.  Clang treats the redefinition as an error under
# -Werror,-Wmacro-redefined.  Strip it here so meson's level-3 value wins.
%global optflags %(echo %{optflags} | sed 's/-D_FORTIFY_SOURCE=[^ ]*//g')

%description
Merovingian is a Matrix Protocol homeserver focused on secure
implementation, runtime hardening, and auditable dependency boundaries.

%prep
%autosetup

%build
# The hardened profile, as every package and release build (ADR-0742):
# %%meson passes --buildtype=plain, and the later --buildtype=release wins.
%meson \
    --buildtype=release \
    --wrap-mode=forcefallback \
    -Dhardening=true \
    -Dbuild_tests=false \
    -Dbuild_fuzz=false \
    -Dcpp_link_args='-pie -Wl,-z,relro -Wl,-z,now' \
    -Dc_link_args='-pie -Wl,-z,relro -Wl,-z,now'
%meson_build

%install
%meson_install --skip-subprojects
install -D -m 0644 packaging/systemd/merovingian.service \
    %{buildroot}%{_unitdir}/merovingian.service
install -d -m 0755 %{buildroot}%{_sysconfdir}/merovingian
install -m 0644 config/merovingian.conf.example \
    %{buildroot}%{_sysconfdir}/merovingian/merovingian.conf.example
# LiveKit beside Merovingian (ADR-0860): unit installed disabled, key setup helper,
# sample LiveKit configuration. livekit-server itself is not shipped.
install -D -m 0644 packaging/systemd/merovingian-livekit.service \
    %{buildroot}%{_unitdir}/merovingian-livekit.service
install -D -m 0755 packaging/livekit/merovingian-livekit-setup \
    %{buildroot}%{_sbindir}/merovingian-livekit-setup
install -m 0644 config/livekit.yaml.example \
    %{buildroot}%{_sysconfdir}/merovingian/livekit.yaml.example

%pre
if ! getent group merovingian >/dev/null 2>&1; then
    groupadd -r merovingian
fi
if ! getent passwd merovingian >/dev/null 2>&1; then
    useradd -r -g merovingian -d /var/lib/merovingian \
            -s /sbin/nologin \
            -c "Merovingian homeserver" \
            merovingian
fi
# The LiveKit SFU's own account (ADR-0860): it never shares merovingian's.
if ! getent group merovingian-livekit >/dev/null 2>&1; then
    groupadd -r merovingian-livekit
fi
if ! getent passwd merovingian-livekit >/dev/null 2>&1; then
    useradd -r -g merovingian-livekit -d /nonexistent -M \
            -s /sbin/nologin \
            -c "LiveKit SFU for Merovingian" \
            merovingian-livekit
fi
# openSUSE's %%systemd_post applies the preset policy only to units %%systemd_pre
# marked as new before their files were installed; without this it applies none.
# Never merovingian-livekit.service: it stays disabled until the operator has run
# merovingian-livekit-setup (ADR-0860).
%systemd_pre merovingian.service

%post
# Not merovingian-livekit.service: %%systemd_post applies the host's preset policy, which
# could enable it before the operator has run merovingian-livekit-setup (ADR-0860).
%systemd_post merovingian.service
install -d -o merovingian -g merovingian -m 0750 /var/lib/merovingian
install -d -o merovingian -g merovingian -m 0750 /var/log/merovingian
# Registration tokens are minted by an operator and expire (ADR-0886): the
# package no longer writes one. Tell the operator about a token file left
# by an older package; the server ignores it and logs the key at CRITICAL (ADR-0891).
if [ -f "%{_sysconfdir}/merovingian/registration-token" ]; then
    echo "merovingian: %{_sysconfdir}/merovingian/registration-token is no longer used. Remove security.registration.token_file from the config, delete the file and mint tokens with POST /_merovingian/admin/registration_tokens."
fi

%preun
%systemd_preun merovingian.service merovingian-livekit.service

%postun
%systemd_postun_with_restart merovingian.service merovingian-livekit.service

%files
%license LICENSE
%doc README.md docs/user-manual.md docs/release-process.md
%{_bindir}/merovingian-server
%{_bindir}/merovingian-db-migrate
%dir %{_libexecdir}/merovingian
%{_libexecdir}/merovingian/merovingian-thumbnail-worker
%{_libexecdir}/merovingian/merovingian-fed-worker
%{_unitdir}/merovingian.service
%{_unitdir}/merovingian-livekit.service
%{_sbindir}/merovingian-livekit-setup
%dir %{_sysconfdir}/merovingian
%{_sysconfdir}/merovingian/merovingian.conf.example
%{_sysconfdir}/merovingian/livekit.yaml.example

%changelog
* Tue Nov 17 2026 James Chapman <claude@ping.me.uk> - 1.1.3-1
- Merovingian 1.1.3

* Tue Nov 17 2026 James Chapman <claude@ping.me.uk> - 1.1.2-1
- Merovingian 1.1.2

* Mon Nov 16 2026 James Chapman <claude@ping.me.uk> - 1.1.1-1
- Merovingian 1.1.1

* Sun Nov 15 2026 James Chapman <claude@ping.me.uk> - 1.1.0-1
- Merovingian 1.1.0

* Sun Nov 15 2026 James Chapman <claude@ping.me.uk> - 1.0.3-1
- Merovingian 1.0.3

* Sat Nov 14 2026 James Chapman <claude@ping.me.uk> - 1.0.2-1
- Merovingian 1.0.2

* Thu Nov 12 2026 James Chapman <claude@ping.me.uk> - 1.0.1-1
- Merovingian 1.0.1

* Wed Nov 11 2026 James Chapman <claude@ping.me.uk> - 1.0.0-1
- Merovingian 1.0.0

* Wed Nov 11 2026 James Chapman <claude@ping.me.uk> - 0.12.93-1
- Release-gate audit, low and informational findings

* Wed Nov 11 2026 James Chapman <claude@ping.me.uk> - 0.12.92-1
- Release-gate audit, medium findings

* Wed Nov 11 2026 James Chapman <claude@ping.me.uk> - 0.12.91-1
- Bound the work one request can hold the runtime lock for (release-gate audit, high findings).

* Tue Nov 10 2026 James Chapman <claude@ping.me.uk> - 0.12.90-1
- Publish releases from v<version> tags that name the meson.build version; ship both worker binaries in release tarballs; attach a signed SBOM to every release and latest build.

* Tue Nov 10 2026 James Chapman <claude@ping.me.uk> - 0.12.89-1
- Name every module header and source in PascalCase.

* Tue Nov 10 2026 James Chapman <claude@ping.me.uk> - 0.12.88-1
- Bind federation worker key-claim and key/profile query relays to the verified request (GHSA-3p5v-vrg8-f545).

* Tue Nov 10 2026 James Chapman <claude@ping.me.uk> - 0.12.87-1
- Cap the fallback keys one device may hold (GHSA-3p9g-gpvx-2cx9).

* Tue Nov 10 2026 James Chapman <claude@ping.me.uk> - 0.12.86-1
- Close issues 550, 551 and 552: restore epoch in sync tokens, test placement.

* Mon Nov 09 2026 James Chapman <claude@ping.me.uk> - 0.12.85-1
- Fix the federation and event-auth low findings of security audit run 4.

* Mon Nov 09 2026 James Chapman <claude@ping.me.uk> - 0.12.84-1
- Fix the client, account and media low findings of security audit run 4.

* Mon Nov 09 2026 James Chapman <claude@ping.me.uk> - 0.12.83-1
- Fix the high and medium findings of security audit run 4.

* Sat Nov 07 2026 James Chapman <claude@ping.me.uk> - 0.12.82-1
- Long CI jobs wait for a gate so Sonar and CodeQL start first.

* Sat Nov 07 2026 James Chapman <claude@ping.me.uk> - 0.12.81-1
- Fix the low findings of the November project analysis

* Sat Nov 07 2026 James Chapman <claude@ping.me.uk> - 0.12.80-1
- Split the remaining multi-type files into one file per type

* Fri Nov 06 2026 James Chapman <claude@ping.me.uk> - 0.12.79-1
- Split the largest multi-type files into one file per class or struct

* Fri Nov 06 2026 James Chapman <claude@ping.me.uk> - 0.12.78-1
- Clear the high CodeQL alerts open on main

* Wed Nov 04 2026 James Chapman <claude@ping.me.uk> - 0.12.76-1
- Fix the medium findings of the November project analysis

* Wed Nov 04 2026 James Chapman <claude@ping.me.uk> - 0.12.75-1
- Serve the federation published room directory

* Wed Nov 04 2026 James Chapman <claude@ping.me.uk> - 0.12.73-1
- Lazy-load room members on /sync and /context

* Wed Nov 04 2026 James Chapman <claude@ping.me.uk> - 0.12.72-1
- Fix the high severity findings of the November project analysis

* Tue Nov 03 2026 James Chapman <claude@ping.me.uk> - 0.12.71-1
- Fix the low and informational findings of security audit run 2

* Tue Nov 03 2026 James Chapman <claude@ping.me.uk> - 0.12.70-1
- Fix the medium findings of security audit run 2

* Tue Nov 03 2026 James Chapman <claude@ping.me.uk> - 0.12.69-1
- Fills the FreeBSD package, which held no files, and publishes a Fedora 44 RPM
  alongside the one built on fedora:latest.

* Mon Nov 02 2026 James Chapman <claude@ping.me.uk> - 0.12.67-1
- Fixes the five high findings of security audit run 2: event depth, sync token
  counter poisoning, createRoom entry caps, device-list fan-out, non-state auth events.

* Sat Oct 31 2026 James Chapman <claude@ping.me.uk> - 0.12.66-1
- Every CI workflow installs its Python build tools from hash-locked wheels
  (SonarQube Cloud findings).

* Sat Oct 31 2026 James Chapman <claude@ping.me.uk> - 0.12.65-1
- The federation dispatch worker always wakes for a shutdown request; the SQLite room
  snapshot read no longer chains its table reads through `&&` (SonarQube Cloud findings).

* Fri Oct 30 2026 James Chapman <claude@ping.me.uk> - 0.12.64-1
- Complement run 12 fixes.

* Thu Oct 29 2026 James Chapman <claude@ping.me.uk> - 0.12.63-1
- Complement run 10 fixes.

* Thu Oct 29 2026 James Chapman <claude@ping.me.uk> - 0.12.62-1
- Outbound URL parsing assigns the unbracketed IPv6 host directly; three SonarQube Cloud
  move-constructor findings are recorded as false positives (ADR-0268).

* Thu Oct 29 2026 James Chapman <claude@ping.me.uk> - 0.12.61-1
- Join-state key resolution no longer hangs when a lookup throws; third-party CI actions
  are pinned to full commit SHAs.

* Wed Oct 28 2026 James Chapman <claude@ping.me.uk> - 0.12.60-1
- Fixes from the ninth Complement run: membership events accepted for another server are
  forwarded to the room, presence, and sync, backfill and device-list fixes.

* Tue Oct 27 2026 James Chapman <claude@ping.me.uk> - 0.12.59-1
- Federation workers resolve remote signing keys again, and joins and leaves set their own
  origin_server_ts instead of signing the resident server's.
- Run the SonarQube Cloud analysis from CI against the build's compilation database.
* Tue Oct 27 2026 James Chapman <claude@ping.me.uk> - 0.12.58-1
- Make the password policy configurable (character classes and minimum length, strict by
  default), answer a refused password with M_WEAK_PASSWORD, and relax the policy for Complement.
* Mon Oct 26 2026 James Chapman <claude@ping.me.uk> - 0.12.57-1
- Add an explicit federation private-range allowlist and acknowledged open registration with m.login.dummy, and accept dot-less remote media origins, so the Complement suite can run against a release build.
* Mon Oct 26 2026 James Chapman <claude@ping.me.uk> - 0.12.56-1
- Answer 404 M_UNRECOGNIZED for unknown client API endpoints before checking the access token; log a missing token as a missing token.

* Mon Oct 26 2026 James Chapman <claude@ping.me.uk> - 0.12.54-1
- Integrate main, including documentation branding, while retaining DB-6 PostgreSQL fixture isolation.

* Mon Oct 26 2026 James Chapman <claude@ping.me.uk> - 0.12.53-1
- Integrate main while retaining the published documentation branding.

* Mon Oct 26 2026 James Chapman <claude@ping.me.uk> - 0.12.52-1
- CodeQL no longer reports cpp/unused-static-function on Catch2 test sources: the SARIF is filtered before upload.

* Sun Oct 25 2026 James Chapman <claude@ping.me.uk> - 0.12.51-1
- SonarQube Cloud ignores test code and developer tooling; the server, packaging and CI workflows stay analysed.

* Sun Oct 25 2026 James Chapman <claude@ping.me.uk> - 0.12.50-1
- The DB-6 PostgreSQL admission test runs on a database of its own, so a background federation retry can no longer write during its capture window.

* Sun Oct 25 2026 James Chapman <claude@ping.me.uk> - 0.12.49-1
- Match the published OMG Software and Merovingian logo assets on the documentation site.

* Sun Oct 25 2026 James Chapman <claude@ping.me.uk> - 0.12.48-1
- Leaving a room no longer fails with 500 when the room's state cannot be resolved locally; every persistence failure on the leave path is logged at warning level.

* Sun Oct 25 2026 James Chapman <claude@ping.me.uk> - 0.12.47-1
- Collapse every database migration into one v1 initial schema; a database created by an earlier build is refused, not upgraded.

* Sun Oct 25 2026 James Chapman <claude@ping.me.uk> - 0.12.46-1
- Documentation site takes the OMG Software theme: dark by default, OMG orange accent, system fonts, OMG logo and favicon.

* Sat Oct 24 2026 James Chapman <claude@ping.me.uk> - 0.12.45-1
- Sliding sync reports limited and prev_batch on a truncated room timeline, and resends history when timeline_limit grows (expanded_timeline).
- Log every library each process runs at startup, marked static or dynamic, including the thumbnail worker's libpng and libjpeg-turbo.

* Sat Oct 24 2026 James Chapman <claude@ping.me.uk> - 0.12.44-1
- Deliver email pushers through an optional SMTP relay (server.email.*): the account's own address, an unread count, a delayed and throttled digest.

* Fri Oct 23 2026 James Chapman <claude@ping.me.uk> - 0.12.43-1
- Update the SQLite, yyjson, Catch2 and curl wrap pins; remove the unused OpenSSL, LibSodium and libpq wraps.

* Fri Oct 23 2026 James Chapman <claude@ping.me.uk> - 0.12.42-1
- Test that a database written by an older release opens, migrates and serves under the new one.

* Fri Oct 23 2026 James Chapman <claude@ping.me.uk> - 0.12.41-1
- Serve named media downloads and upload filenames; add asynchronous uploads and opt-in URL previews (conformance audit, media).

* Fri Oct 23 2026 James Chapman <claude@ping.me.uk> - 0.12.40-1
- Let users create, delete, enable and reorder push rules; count unread notifications by push rule; retry failed push notifications.

* Thu Oct 22 2026 James Chapman <claude@ping.me.uk> - 0.12.39-1
- Index the in-memory event store by event ID and by stream order.

* Thu Oct 22 2026 James Chapman <claude@ping.me.uk> - 0.12.38-1
- Conformance audit wave 4: room account data, account data validation, generated usernames, typing expiry, search of left rooms.

* Thu Oct 22 2026 James Chapman <claude@ping.me.uk> - 0.12.37-1
- Send appservices invites to their virtual users, ephemeral data, and the events createRoom makes; add appservice ping and network directories.
- Forward send_attempt to identity servers on requestToken.

* Thu Oct 22 2026 James Chapman <claude@ping.me.uk> - 0.12.36-1
- Fix federation conformance findings: restricted joins through this server as resident, every listed signing key checked, hash mismatches on membership endpoints redacted, m.tz profile queries.

* Thu Oct 22 2026 James Chapman <claude@ping.me.uk> - 0.12.35-1
- Answer 200 for a stored profile change when propagation to a room fails; send profile updates only to rooms whose state holds the user joined.

* Wed Oct 21 2026 James Chapman <claude@ping.me.uk> - 0.12.34-1
- Fix the low-severity findings of security audit run-1 (federation fan-out, remote media owner, room versions, outbound headers, thirdparty lookups).

* Wed Oct 21 2026 James Chapman <claude@ping.me.uk> - 0.12.33-1
- Bound the work requests can force while the server-wide lock is held (sliding-sync extensions, push rules, account data, appservice namespaces, remote media).

* Wed Oct 21 2026 James Chapman <claude@ping.me.uk> - 0.12.32-1
- Accept federated restricted joins authorised by a joined member with invite power.

* Wed Oct 21 2026 James Chapman <claude@ping.me.uk> - 0.12.31-1
- Verify the authorising server's signature on restricted joins received by worker relay or backfill.
- Bound sliding-sync list sorting and request sizes so one request cannot stall the server.

* Mon Oct 19 2026 James Chapman <claude@ping.me.uk> - 0.12.30-1
- Send a display name or avatar change to every joined room as an m.room.member join.
- Keep read receipts in the database and honour threaded receipts in unread counts.

* Sun Oct 18 2026 James Chapman <claude@ping.me.uk> - 0.12.29-1
- Reconcile documentation with implementation; document backup and restore procedures.

* Sat Oct 17 2026 James Chapman <claude@ping.me.uk> - 0.12.28-1
- Queue appservice transactions durably; commit to-device sends atomically with per-sender message IDs.
- Retain and retry federation PDUs whose history is missing instead of dropping them.

* Fri Oct 16 2026 James Chapman <claude@ping.me.uk> - 0.12.27-1
- Give every createRoom its own room ID; check out packaging files with LF endings.
- Stop duplicate federation transaction processing and OpenBSD CI hangs; read worker room reloads as one snapshot.

* Thu Oct 15 2026 James Chapman <claude@ping.me.uk> - 0.12.26-1
- Fix the remaining low findings of the 29 September 2026 security audit.

* Thu Oct 08 2026 James Chapman <claude@ping.me.uk> - 0.12.25-1
- Fix CSAZ-6, CSAZ-9 and CSAZ-12 of the 29 September 2026 security audit.

* Thu Oct 08 2026 James Chapman <claude@ping.me.uk> - 0.12.24-1
- Count a waiting sync request against the rate limit once.

* Wed Oct 07 2026 James Chapman <claude@ping.me.uk> - 0.12.23-1
- Fix every AUTH finding of the 29 September 2026 security audit.

* Wed Oct 07 2026 James Chapman <claude@ping.me.uk> - 0.12.21-1
- Fetch remote media on a dedicated pool so a client can load several
  remote attachments at once.

* Wed Oct 07 2026 James Chapman <claude@ping.me.uk> - 0.12.20-1
- Read media bytes from the database on demand instead of holding every
  stored media file in memory.

* Tue Oct 06 2026 James Chapman <claude@ping.me.uk> - 0.12.19-1
- Close the remaining six 2026-09-29 security audit medium findings (AUTH-3,
  FED-6, MED-5, DB-5, CSAZ-10, DB-2).

* Mon Oct 05 2026 James Chapman <claude@ping.me.uk> - 0.12.18-1
- Make operational budgets configurable and raise normal traffic defaults

* Sun Oct 04 2026 James Chapman <claude@ping.me.uk> - 0.12.17-1
- fix(security): address security audit findings; see CHANGELOG.md 0.12.17

* Sun Oct 04 2026 James Chapman <claude@ping.me.uk> - 0.12.16-1
- docs: publish the documentation site to GitHub Pages; see CHANGELOG.md 0.12.16

* Wed Sep 30 2026 James Chapman <claude@ping.me.uk> - 0.12.15-1
- fix(security): complete the 2026-09-29 security audit fixes (HTTP-1, HTTP-8) and bump version; see CHANGELOG.md 0.12.15

* Tue Sep 29 2026 James Chapman <claude@ping.me.uk> - 0.12.14-1
- docs(security): second full security audit report; see CHANGELOG.md 0.12.14

* Mon Sep 28 2026 James Chapman <claude@ping.me.uk> - 0.12.13-1
- fix(security): fixes from the 0.12.12 security audit; see CHANGELOG.md 0.12.13 for what is fixed and what is deferred

* Fri Sep 11 2026 James Chapman <claude@ping.me.uk> - 0.12.12-1
- docs: correct stale and inaccurate documentation found by a full audit against the code; add module guides for federation_worker, ipc and push

* Fri Sep 11 2026 James Chapman <claude@ping.me.uk> - 0.12.11-1
- fix: correct duplicate hashes in federated join and leave templates

* Fri Sep 11 2026 James Chapman <claude@ping.me.uk> - 0.12.10-1
- fix(e2ee): devices of users on other servers always showed as unverified. The /keys/query federation proxy discarded remote master and self-signing keys; the requester's own user-signing signature over a remote master key was never merged back; signatures on cross-signing keys were looked up under the wrong key ID; keys served over federation and in m.device_list_update lacked the owner's cross-signing signatures; m.signing_key_update was neither sent nor handled. The proxy now also drops keys for users the remote server was not asked about. Signature visibility defined in ADR-0060; remote keys proxied not cached per ADR-0061.

* Tue Sep 08 2026 James Chapman <claude@ping.me.uk> - 0.12.9-1
- fix(security): September 2026 security audit - all 33 confirmed findings fixed. POST /refresh bypassed the locked-account gate and could mint access tokens for a locked account indefinitely (H-01); refresh resurrected deleted devices (H-02); accepted plain-HTTP sockets stayed blocking on send, so one slow reader parked a worker (H-03); per-PDU trust failures were zeroed at transaction end, letting a peer flood forged PDUs without ever tripping the circuit breaker (H-04); the event signer logged full signing payloads and signed event bodies (H-05); v2 state resolution omitted authorising_user_member for restricted joins (H-06) and ignored string-encoded power levels in room versions 1-9 (H-07). Eleven medium and fifteen low findings also fixed, covering registration-token rotation, HashDoS-resistant rate-limit buckets, CORS on transport errors, v1 invite room versions, the exported federation verifier, the literal discovery overload, Ed25519 secret validation, 3PID secret bindings, byte-exact BYTEA round-tripping, cross-process migration serialisation, and log redaction. ADR-0057, ADR-0058, ADR-0059 recorded.

* Mon Sep 07 2026 James Chapman <claude@ping.me.uk> - 0.12.8-1
- Enforce configured log levels and reduce duplicate operation warnings.

* Sun Sep 06 2026 James Chapman <claude@ping.me.uk> - 0.12.7-1
- fix(security): 0.12.6 security audit - all 8 findings fixed. Federation send_join/send_leave/send_knock ran signature and content-hash checks but never the room authorization rules before persisting, so any remote server with a valid signing key could join a user into an invite-only room (M-01, critical); SRV delegation moved the TLS identity to the SRV target, letting unsigned DNS choose which certificate is trusted for a server's keys (M-02); GET /rooms/{roomId}/state/{eventType}/{stateKey} returned state to any authenticated user with no membership check (M-03); single-device logout left the paired refresh token usable (M-04); password change revoked all tokens then restored the caller's device with an unfiltered UPDATE, resurrecting previously revoked tokens (M-05); request bodies had no total deadline or throughput floor (M-06); TLS sockets returned to blocking mode after the handshake so a partial TLS record could park a worker thread past every deadline (M-07); the thumbnail decoder ran under the general server seccomp filter, which permits sockets, exec and path-based filesystem access, while the BSDs confined it with pledge/cap_enter (M-08). M-06 and M-07 ship together - the body deadline is inert on TLS listeners without the TLS fix. ADR-0052, ADR-0053, ADR-0054 recorded.
* Sat Sep 05 2026 James Chapman <claude@ping.me.uk> - 0.12.7-1
- fix(locking): remove the recursive-mutex release defect class (issue #487) - runtime.mutex is now a RuntimeMutex that records its owning thread; NetworkIoUnlock and ScopedGuardRelease collapse into one RuntimeLockRelease that drains every recursion level the calling thread holds and restores exactly that many on exit, throwing paths included; a third live instance of the stall is fixed in invite_user_by_threepid, where the identity-server store-invite round trip ran with the dispatcher's guard still held; join_room's ~350-line released region is extracted into perform_federated_join so the lock boundary is a function boundary; no hand-written release of the runtime mutex remains in include/ or src/, and reject-unsafe.sh now matches ->unlock() as well as .unlock()

* Fri Sep 04 2026 James Chapman <claude@ping.me.uk> - 0.12.5-1
- fix(security): 0.12.5 security audit fixes - no plaintext server signing secret on generation or rotation and a master key is now required to start (#1); an unlockable master key is refused rather than used from swap (#2); the signing-secret box key is cached against the master key file identity (#3); Ed25519 seeds held in core::SecretBuffer end to end across keygen, secret_box_decrypt and both signing providers (#4-#7, #16); federation media Content-Disposition derived from the inline-safe allow-list instead of hardcoded inline (#8); thumbnail worker sandboxed with pledge on OpenBSD and Capsicum on FreeBSD (#9); startup hardening self-check no longer blocks Tier 1 BSD startup (#10); bounded ThreadPool queue, federation typing/receipt state and media repository (#11-#13, #19); RAII release of runtime.mutex around every outbound call (#14); SSO redirectUrl allowlist requires a URL boundary after the matched prefix (#15); stored signing-key rows zeroise their own secret (#17); PostgreSQL migrations run as the migration role, BREAKING - existing databases need one REASSIGN OWNED, see packaging/postgresql/provision-roles.sql (#18); master key file read unbuffered (#20); core-dump policy fails on prctl(PR_SET_DUMPABLE) failure (#21); secret files must be mode 0400, BREAKING - chmod required before upgrade (#22); server.server_name validated against the Matrix grammar (#23); a malformed token expiry is treated as expired rather than as never expiring (#24)
* Wed Sep 02 2026 James Chapman <claude@ping.me.uk> - 0.12.4-1
- Enforce Matrix authorization rules 1, 8 and 9 in full
- Close a fail-open in local event authorization
- Implement POST /account/deactivate and per-account login throttling
- Set media content-security headers and bound sliding-sync state

* Tue Sep 02 2026 James Chapman <claude@ping.me.uk> - 0.12.3-1
- Apply PostgreSQL privilege separation on connect
- Refuse email pushers instead of discarding them

* Mon Aug 31 2026 James Chapman <claude@ping.me.uk> - 0.12.2-1
- Correct stale production-milestone rows after the 0.12.1 release
- Close remaining gaps recorded in the 0.12.1 release PR

* Mon Aug 31 2026 James Chapman <claude@ping.me.uk> - 0.12.1-1
- HTTP/1.1 keep-alive and tiered production rate limiting
- Application Service API: registration, auth, transactions, third-party lookups
- SSO login (m.login.sso) and the m.login.token exchange
- Fail-closed federation worker hardening on non-Linux platforms
- Runtime lock: deadlock fix and exception-safe release

* Fri Aug 28 2026 James Chapman <claude@ping.me.uk> - 0.11.13-1
- Release runtime.mutex across blocking outbound federation calls
- Report each user at most once in sync device_lists

* Mon Aug 24 2026 James Chapman <claude@ping.me.uk> - 0.11.12-1
- Fix: the server signing key is no longer silently replaced when its published valid_until_ts window lapses, which left the runtime signing provider unable to sign any locally composed event (403 on every room send) and peers rejecting the unpublished key.
* Mon Aug 10 2026 James Chapman <claude@ping.me.uk> - 0.11.11-1
- Documentation only: Matrix v1.19 gap audit recorded in docs/todos/capability-gaps.md (Application Service API and Push Gateway API were absent and untracked; push delivery is a stub). No behaviour change.
* Fri Aug 08 2026 James Chapman <claude@ping.me.uk> - 0.11.10-1
- Discovery test-seam for hermetic identity-server mocking; bind/unbind/requestToken now drive the remote IS (mode-2 unbind via stored client_secret+sid); MSC4186 multi-list sliding-sync combination.
* Fri Aug 07 2026 James Chapman <claude@ping.me.uk> - 0.11.9-1
- Capability-gap closures: remote 3PID identity-server lookup (store-invite) for third-party invites with durable account_threepids bindings; MSC4186 sliding sync required_state merge for list+subscription; rate-limit /_merovingian/admin/* routes; consistent 401/403 admin authentication.
* Tue Aug 04 2026 James Chapman <claude@ping.me.uk> - 0.11.8-1
- Notify a user's own devices when any of their devices upload keys, fixing cross-device verification hangs where the receiving device never learned the new device's keys.
* Tue Aug 04 2026 James Chapman <claude@ping.me.uk> - 0.11.7-1
- Improve /sync diagnostics for to-device delivery; add verification-shaped to-device tests for legacy and sliding sync.

* Mon Aug 03 2026 James Chapman <claude@ping.me.uk> - 0.11.6-1
- Signing key lifecycle: reject expired keys on startup, auto-rotate, and fail closed if key server cache cannot be pre-warmed.

* Mon Jul 27 2026 James Chapman <claude@ping.me.uk> - 0.11.5-1
- Matrix spec v1.19 behaviour changes (Phase 3): per-room server ACL enforcement (MSC4436) and encrypted history sharing to-device coverage (MSC4268).

* Fri Jul 24 2026 James Chapman <claude@ping.me.uk> - 0.11.2-1
- Matrix spec v1.19 behaviour changes (Phase 2): publicRooms server-defined order, m.key_backup account data, image packs, and unsigned.replaces_state for state events.

* Thu Jul 23 2026 James Chapman <claude@ping.me.uk> - 0.11.1-1
- Fix legacy /sync missing unread_notifications counts (issue: Element unread indicator stuck after reading)

* Wed Jul 22 2026 James Chapman <claude@ping.me.uk> - 0.10.62-1
- Security fixes for issues #460-#463

* Wed Jul 22 2026 James Chapman <claude@ping.me.uk> - 0.10.61-1
- Resolve open issues #411-#457: spec-conformant state-resolution mainline ordering, federation sender-domain parsing for port-suffixed server names, receipt-baselined sync notification counts, reload-plan coverage for all config blocks, overflow/locale/routing hardening, BLOB media storage, and pinned SQLite durability pragmas.

* Tue Jul 21 2026 James Chapman <claude@ping.me.uk> - 0.10.60-1
- Security (issues #409-#450): membership/redaction authorization power-level fixes, fail-closed rate limiter with bounded buckets, bounded curl header allocations, policy-server call moved outside runtime.mutex, bounded federation dedup ring, real AV scanner verdict wiring, IPC cipher key zeroization, audit sink installed on worker threads, typing EDU origin/JSON fixes, TSan-only seccomp personality(), null-terminated crypto buffers, token hash/log hardening, PostgreSQL identifier validation, media_id validation unification, tightened MIME sniffing, and documented pdu_sink trust boundary.

* Thu Jul 16 2026 James Chapman <claude@ping.me.uk> - 0.10.59-1
- Security/crypto-boundary (issue #396): route all libsodium access through src/crypto/ and src/auth/; src/ipc/channel.cpp now uses crypto::IpcStreamCipher.
- Registration token loading (issue #406): load token file into core::SecretBuffer and fail closed if mlock fails.
- Key-backup deletion (issue #404): scope session deletion to (user_id, version).

* Thu Jul 16 2026 James Chapman <claude@ping.me.uk> - 0.10.58-1
- docs: restructure README.md around latest-release, artifact verification, installation/configuration, first-start, upgrade, and troubleshooting sections.

* Thu Jul 16 2026 James Chapman <claude@ping.me.uk> - 0.10.57-1
- feat(events): implement third-party (3PID) invite authorization (spec rule 4.3.1) and gate m.room.third_party_invite creation on invite power; add crypto::ed25519_verify.

* Wed Jul 15 2026 James Chapman <claude@ping.me.uk> - 0.10.56-1
- fix(security): redact a bare "token" query parameter in logs, stop requiring access-token authentication on /refresh, mark accepted client sockets close-on-exec, fail closed on floats in the signing/hashing canonical JSON path, and wrap the operator master key and its derived keys (secret-box, access-token HMAC, IPC auth) in zeroising buffers.

* Wed Jul 15 2026 James Chapman <claude@ping.me.uk> - 0.10.55-1
- docs: consolidate every security-relevant rule scattered across ~25 module AGENTS.md files into docs/security-coding-rules.md, an explained reference with a "why" for each rule; security/coding-rules.md is now a pointer to it.

* Wed Jul 15 2026 James Chapman <claude@ping.me.uk> - 0.10.54-1
- fix(security): reject self-leave from a banned or never-joined user (ban-evasion bypass), reject events with an unrecognized membership value, reject federation PDUs verified with an expired signing key, sniff actual media content instead of trusting the declared Content-Type, and reject Content-Type headers containing '|' (internal pipe-format injection).

* Tue Jul 14 2026 James Chapman <claude@ping.me.uk> - 0.10.53-1
- fix(sync): Simplified Sliding Sync timeline and required_state events now carry event_id and drop federation-only PDU fields instead of leaking the raw stored event, which was silently failing client-side deserialization and dropping all inbound messages.

* Tue Jul 14 2026 James Chapman <claude@ping.me.uk> - 0.10.52-1
- fix(sync): reject a Sliding Sync pos ahead of the live stream with 400 M_UNKNOWN_POS instead of ratcheting it, which silently swallowed all inbound events after a server restart.

* Tue Jul 14 2026 James Chapman <claude@ping.me.uk> - 0.10.51-1
- fix(sync): wrap the receipts/typing extensions' per-room payload in a type-tagged event, fixing a sync storm caused by matrix-rust-sdk rejecting the malformed bare-content shape.

* Mon Jul 13 2026 James Chapman <claude@ping.me.uk> - 0.10.50-1
- fix(sync): scope the Sliding Sync long-poll wake check to the extensions/lists a connection actually requested, fixing a sync storm on Element X's e2ee/to_device-only connection.

* Mon Jul 13 2026 James Chapman <claude@ping.me.uk> - 0.10.49-1
- fix(sync): scope the Sliding Sync long-poll wake check to the requesting user's own rooms.

* Sun Jul 12 2026 James Chapman <claude@ping.me.uk> - 0.10.48-1
- docs: reference latest raw MSC4186 proposal and document stable v4 endpoint shape.

* Sun Jul 12 2026 James Chapman <claude@ping.me.uk> - 0.10.46-1
- docs: fix accuracy errors and gaps found in a full documentation audit.

* Sat Jul 11 2026 James Chapman <claude@ping.me.uk> - 0.10.45-1
- fix(sync): route stable POST /_matrix/client/v4/sync and accept body-level pos/timeout; accept singular range in sliding sync lists.

* Sat Jul 11 2026 James Chapman <claude@ping.me.uk> - 0.10.43-1
- fix(sync): preserve a Sliding Sync snapshot until a later request acknowledges its position, so a cancelled or retried Element X request cannot lose its room window.

* Sat Jul 11 2026 James Chapman <claude@ping.me.uk> - 0.10.41-1
- test(sync): add opt-in authenticated live Sliding Sync long-poll probe.

* Sat Jul 11 2026 James Chapman <claude@ping.me.uk> - 0.10.40-1
- fix(sync): sliding sync room list now uses the persistent store as the source of truth, so rooms created on one device are visible on another device via MSC4186 sliding sync.

* Fri Jul 10 2026 Release Engineering <releases@merovingian.io> - 0.10.39-1
- Fix workflow signing/publish job scheduling after skipped optional jobs.

* Thu Jul 09 2026 James Chapman <claude@ping.me.uk> - 0.10.38-1
- feat(rate-limit,voip,federation): production-grade client-server rate limiting with route-aware defaults and Retry-After, static TURN credentials via server.turn.*, and inbound federation media download endpoint serving local media to remote homeservers.

* Wed Jul 08 2026 James Chapman <claude@ping.me.uk> - 0.10.36-1
- fix(federation-worker,ipc): federation-worker/IPC fixes: exact key-endpoint matching, pool-submit failure responses, outbound-error round-tripping, bounded supervisor shutdown tests, IpcChannel handler-exception safety, make_leave query compliance, pool drain before IPC close, and IPC timeout covering remote HTTP timeout. Replace hard sleeps in integration tests with health-based waits.

* Wed Jul 08 2026 James Chapman <claude@ping.me.uk> - 0.10.34-1
- fix(media): try the mandatory authenticated federation media download endpoint before falling back to the deprecated one, fixing federated attachment downloads that 404'd against servers which disable the deprecated endpoint.

* Wed Jul 08 2026 James Chapman <claude@ping.me.uk> - 0.10.33-1
- docs: add the Merovingian user manual (docs/user-manual.md) covering installation, configuration, running, and day-to-day operation.

* Tue Jul 07 2026 James Chapman <claude@ping.me.uk> - 0.10.32-1
- fix(federation): release the homeserver global lock around inbound federation dispatch and add authenticated per-origin /send abuse controls.
* Mon Jul 06 2026 James Chapman <claude@ping.me.uk> - 0.10.31-1
- fix(federation-worker,ipc): WorkerPool now runs every worker-to-main ingest handler (pdu_ingest, membership_ingest, edu_ingest, invite_ingest, otk_claim_ingest, user_devices_ingest, device_keys_query_ingest, profile_query_ingest, event_query_ingest, sign_request) on a dedicated handler thread pool instead of inline on the IpcChannel dispatch thread, so a slow pdu_ingest can no longer stall every later frame on the same channel — removing the residual main-side throughput bottleneck behind the federation drip-feed.
* Mon Jul 06 2026 James Chapman <claude@ping.me.uk> - 0.10.29-1
- fix(ipc,federation-worker): IpcChannel now routes frames on the reader thread and runs request handlers on a per-channel dispatch thread, fixing two deadlock-until-timeout cycles (worker room_sync vs pdu_ingest response; main pdu_ingest vs proxied outbound reply) that made federated messages stall ~60s each and drip-feed in via origin-server retry backoff
* Sun Jul 05 2026 James Chapman <claude@ping.me.uk> - 0.10.28-1
- fix(federation,e2ee): broadcast local device-list updates to remote joiners and keep EDU-only /send transactions in main after X-Matrix verification
* Sun Jul 05 2026 James Chapman <claude@ping.me.uk> - 0.10.26-1
- fix(federation-worker): a federation worker shard could go fully unresponsive for ~30s at a time with no crash logged, because a single fixed-size thread pool handled both new incoming requests and synchronous IPC callbacks back to main; a burst of the latter could occupy every thread and starve the former. Splits into a local_pool (endpoints answered from the worker's own snapshot) and a new relay_pool (federation.worker.relay_threads, default 32, for endpoints that can block on main or on outbound HTTP)
* Sat Jul 04 2026 James Chapman <claude@ping.me.uk> - 0.10.25-1
- diag(federation): WorkerPool::handle() now logs the status, body length, and a short body prefix of every reply a federation worker sends back, to determine whether handle_inbound_federation_request's own logging has a real gap or the reply is coming from somewhere else entirely
* Sat Jul 04 2026 James Chapman <claude@ping.me.uk> - 0.10.24-1
- fix(federation,security): the federation worker's user_devices_provider, device_keys_query_provider, and profile_query_provider decided their answers from a per-process in-memory snapshot hydrated once at worker startup with no refresh mechanism, so a remote server querying a real local user's devices to share an E2EE room key could get a spurious 404 forever; all three are now relayed to main over IPC the same way one_time_keys_claim_provider is
* Sat Jul 04 2026 James Chapman <claude@ping.me.uk> - 0.10.23-1
- fix(media,security): remote-fetched media fabricated a scanner-clean/decoder-safe verdict for federated content; the remote fetch now reports scanner_clean=false honestly, and a new MediaAcceptancePolicy (allow/allow-after-scan/quarantine/deny) is configurable independently for local uploads and remote fetches (security.media.local_upload_policy, security.media.remote_fetch_media_policy), defaulting remote-fetched media to quarantine
- fix(media,security): the outbound federation media download URL omitted the {serverName} path segment required by the spec and neither segment was percent-encoded; both are now included and encoded via remote_media_download_url()
- fix(http,security): trusted-proxy X-Forwarded-For rate-limit keying accepted any non-empty value verbatim with no IP validation, letting spoofed pseudo-IP values defeat per-IP rate limiting; the candidate is now validated as a real IPv4/IPv6 literal and falls back to the direct peer address otherwise
- fix(media,security): admin media quarantine/release/remove routes accepted unsanitized media IDs from the raw path suffix, treating a trailing query string or path-traversal sequence as part of the media ID; admin_media_id_from_suffix() now strips query strings and rejects unsafe IDs before the admin action runs
* Sat Jul 04 2026 James Chapman <claude@ping.me.uk> - 0.10.22-1
- test(federation): add failure-path integration coverage for the 0.10.19-0.10.21 worker/main relay fixes — membership_ingest (room not found, acceptor unwired), edu_ingest (malformed content, sink unwired), invite_ingest (unknown local invitee, handler unwired), and otk_claim_ingest (double-claim consumption, no key available) — closing gaps where only the accepted/happy path was previously tested
* Sat Jul 04 2026 James Chapman <claude@ping.me.uk> - 0.10.21-1
- fix(federation): federation worker's invite_handler persisted a federated invite's membership row, invite metadata, and event only into the worker's own local store, never relaying it to main — the same class of bug 0.10.19 fixed for membership_acceptor. A remote server inviting a local user to a room hosted elsewhere was silently swallowed with no trace anywhere. invite_handler now relays through main via a new invite_ingest IPC call
- fix(federation,security): federation worker's one_time_keys_claim_provider decided key availability from a per-process in-memory snapshot taken once at worker startup, risking a one-time prekey being handed out twice (breaking Olm's single-use guarantee) if a worker ever fell back to main, and going permanently stale once its startup snapshot was exhausted even as fresh keys were uploaded through main. one_time_keys_claim_provider now relays through main via a new otk_claim_ingest IPC call so every claim is decided against the single authoritative store
- fix(federation): ordinary messages and state changes never refreshed a federation worker's room snapshot — only the 7 membership-mutating calls did — so worker-served backfill/event/state/state_ids/get_missing_events queries could silently omit recent history in active rooms. send_event and the main-side pdu_ingest relay handler now also call notify_room_changed
* Sat Jul 04 2026 James Chapman <claude@ping.me.uk> - 0.10.20-1
- fix(federation): federation worker's edu_sink was a hard no-op, silently dropping every inbound EDU it handled — including m.direct_to_device, the transport for E2EE megolm room-key shares — while still counting them as "dispatched" in logs; recipients whose key-share transaction landed on a worker shard were left permanently unable to decrypt affected messages with no trace of the failure anywhere in the server logs. edu_sink now relays through main via a new edu_ingest IPC call, the same way pdu_sink and membership_acceptor already do
* Sat Jul 04 2026 James Chapman <claude@ping.me.uk> - 0.10.19-1
- fix(federation): a federated join/leave/knock accepted by a federation worker was never visible to the main process's own room state; every subsequent message from that member was rejected with "sender is not joined to the room" — membership_acceptor now relays through main via a new membership_ingest IPC call, the same way pdu_sink already does
* Fri Jul 03 2026 James Chapman <claude@ping.me.uk> - 0.10.18-1
- fix(federation): worker shard routing hashed the raw percent-encoded room ID from room-scoped federation paths (e.g. make_join's "%21room:example.com"), which never matches the plain-text room_id used by notify_room_changed()/room_service; with more than one federation.worker.shards configured this routed the request to a shard that was never synced for the room, so every room-scoped federation request 404'd even though the room existed locally
* Fri Jul 03 2026 James Chapman <claude@ping.me.uk> - 0.10.17-1
- fix(sync): rooms.leave.<room_id>.timeline in the /sync response was always an empty events array, so a real client never actually saw itself leave even though the server correctly advanced stream_ordering and notified sync; the timeline now includes the user's m.room.member leave event, which real clients (matrix-js-sdk) require to update their own membership state
* Fri Jul 03 2026 James Chapman <claude@ping.me.uk> - 0.10.16-1
- fix(sync,federation): leave_room's repeat-leave idempotent path now refreshes stream_ordering and re-notifies sync/federation on every call, not just the first; previously a client whose earlier leave was stuck under the pre-0.10.15 bug would retry /leave forever without ever healing, because the idempotent no-op path skipped the stream_ordering refresh entirely
* Fri Jul 03 2026 James Chapman <claude@ping.me.uk> - 0.10.15-1
- fix(database): update_membership() now persists stream_ordering on every membership transition (join->leave, invite, kick, ban, rejoin), not just on first insert; previously an existing row's stream_ordering stayed frozen at its original insert value forever, so any since-token comparison against it could never see a later transition as recent
- fix(sync): report a room in the /sync `leave` block whenever the caller's own membership changed to leave/ban/kick since the `since` token, regardless of the `include_leave` filter; previously any leave/kick/ban was silently omitted from incremental sync unless the client opted in with `include_leave: true` (which most clients never set), so `/leave` returned 200 but the room never disappeared from the client's room list
- fix(federation): invite_user/ban_user/kick_user/unban_user now notify the federation worker via room_sync, closing a gap in the 0.10.14 staleness fix that only covered create_room/join_room/leave_room; previously inviting a remote user to an existing, already-resident room could leave the worker permanently unaware of the room, causing the remote server's make_join to 404 indefinitely
* Thu Jul 02 2026 James Chapman <claude@ping.me.uk> - 0.10.14-1
- fix(federation): add security.federation.join_response_max_size (default 64MiB) so send_join for a huge room is no longer rejected with 502 "response_too_large" once it fits within the join timeout budget; the federation-worker IPC frame cap now scales with this value via ipc::frame_bytes_for_response_cap (restart required)
- fix(federation): notify the federation worker via a new room_sync IPC message when create_room/join_room/leave_room change this server's residency, and add database::reload_room() so the worker refreshes its otherwise permanently-stale per-room PersistentStore snapshot instead of 404ing inbound make_join/state for rooms created or joined after its own startup
- fix(database): add database::reconstruct_event_relations() so PersistentEvent prev_event_ids/auth_event_ids/signatures are populated from the event_edges/event_auth/event_signatures tables on every store hydration, not silently left empty after a restart
* Thu Jul 02 2026 James Chapman <claude@ping.me.uk> - 0.10.13-1
- fix(federation): send_join used remote_timeout_seconds instead of the join_timeout_seconds budget, causing large-room joins to fail with 502 "IPC timeout waiting for outbound HTTP result"; also guard perform_sync_outbound_call against timeout_seconds=0 collapsing the IPC window to 10s
- fix(config): add the missing security.federation.join_timeout/join_parallelism/join_race_deadline/join_max_candidates/join_state_key_parallelism and federation.worker.apply_hardening keys to config/merovingian.conf.example
* Thu Jul 02 2026 James Chapman <claude@ping.me.uk> - 0.10.12-1
- test(federation): add a live join_room integration test covering the fast-join/signature-verification code path against a real local TLS server, closing the codecov/patch gap from #341; adds a test-only outbound destination override to HomeserverRuntime (never set by production code) so tests can point federation calls at a local server without weakening the SSRF/loopback policy or the TLS CA trust store
* Wed Jul 01 2026 James Chapman <claude@ping.me.uk> - 0.10.11-1
- feat(federation): fast join - verify and persist critical room state (create/power_levels/join_rules/our own membership) synchronously, defer the bulk membership list to a background task tracked in orphan_futures_, so a large room's join response no longer waits on resolving every member's home server key
- fix(security): verify send_join state/auth_chain event signatures with bounded-parallel remote key resolution (security.federation.join_state_key_parallelism, default 100) instead of trusting the resident server's response wholesale
- fix(federation): advertise all server-supported room versions (v1-v12) in outbound make_join and GET /capabilities instead of a hardcoded v10-v12, which made federation joins to any older-versioned room fail with 400 M_INCOMPATIBLE_ROOM_VERSION against every real resident server
- fix(federation): bound the make_join race with a configurable overall deadline and cap the number of via candidates actually raced, so a join against a large well-federated room returns a definitive response before the client's own fetch times out
* Mon Jun 30 2026 James Chapman <claude@ping.me.uk> - 0.10.10-1
- fix(federation): parallel make_join across candidate servers, configurable join timeout, TTL discovery cache, parallel inbound key resolution for faster remote room joins
* Mon Jun 30 2026 James Chapman <claude@ping.me.uk> - 0.10.9-1
- fix(security): harden federation-worker IPC boundary and key separation - authenticate crypto_kx handshake with master-key MAC (#318); replace hand-rolled IPC JSON parser with fuzzed canonicaljson (#320); noexcept allocation-failure safety in IpcChannel (#324); lower IPC frame cap to 16 MiB and surface oversize drops (#325); minimal worker environment via posix_spawn (#330); worker-specific seccomp + runtime hardening (#319); derive legacy v3 access-token HMAC key from master key, not the Ed25519 seed (#322, breaking - re-login required); handle escaped quotes in X-Matrix Authorization parser (#321); keep server signing secret in SecretBuffer/span, not std::string (#317); main verifies inbound X-Matrix signature and forwards only the verified peer identity to the worker - raw peer credentials never cross IPC (#323)
* Mon Jun 29 2026 James Chapman <claude@ping.me.uk> - 0.10.8-1
- fix(platform): add numeric fallbacks for rseq/membarrier/getcpu/futex_waitv in seccomp filter to prevent SIGSYS on glibc 2.35+ when built with older kernel headers

* Mon Jun 29 2026 James Chapman <claude@ping.me.uk> - 0.10.7-1
- feat(platform): implement OpenBSD pledge/unveil and FreeBSD Capsicum capability mode hardening with CI tests

* Sun Jun 28 2026 James Chapman <claude@ping.me.uk> - 0.10.6-1
- feat(federation): route join/leave outbound calls through federation worker; discovery timeout now honours configured remote_timeout; example config remote_timeout corrected to 60s; deleted-file guard and worktree-safe hook installer

* Sun Jun 28 2026 James Chapman <claude@ping.me.uk> - 0.10.4-1
- feat(federation): make federation worker mandatory; remove enabled/fallback_in_process config; fix TOCTOU channel race, PDU room_id routing for nested JSON, spurious sync wakeup, and zero threads/timeout validation

* Sat Jun 27 2026 James Chapman <claude@ping.me.uk> - 0.10.3-1
- feat(federation): room-sharded federation workers (Phase 3); inbound requests are routed by room ID across N independent merovingian-fed-worker processes using FNV-1a hashing

* Sat Jun 27 2026 James Chapman <claude@ping.me.uk> - 0.10.2-1
- feat(federation): sign-back channel for federation worker (Phase 2); worker delegates Ed25519 signing to main process via IPC so the signing secret never enters the worker

* Sat Jun 27 2026 James Chapman <claude@ping.me.uk> - 0.10.1-1
- feat(federation): introduce merovingian-fed-worker out-of-process federation worker with encrypted IPC channel to isolate federation CPU/IO from client-server threads

* Thu Jun 25 2026 James Chapman <claude@ping.me.uk> - 0.9.23-1
- fix(client-server): implement POST /_matrix/client/v3/pushers/set so Element X can register push notifications without route-not-found errors

* Wed Jun 24 2026 James Chapman <claude@ping.me.uk> - 0.9.21-1
- fix(sync): emit explicit m.typing stop events so typing notifications can restart after a user stops typing

* Tue Jun 23 2026 James Chapman <claude@ping.me.uk> - 0.9.20-1
- fix(database): persist sync_stream_watermark so sync stream IDs cannot roll back across restart
- fix(sync): ensure ephemeral typing and receipt events advance the persistent sync stream counter
- fix(sync): deliver typing notifications to /sync recipients after homeserver restart
- test(database): add regression coverage for sync stream watermark persistence
- test(sync): add typing notification delivery regression test

* Tue Jun 23 2026 James Chapman <claude@ping.me.uk> - 0.9.19-1
- fix(sync): stop ElementX sliding-sync loop caused by repeated room re-inclusion
- fix(sync): wake MSC4186 sliding sync long-poll on typing and read receipts in joined rooms

* Mon Jun 22 2026 James Chapman <claude@ping.me.uk> - 0.9.18-1
- feat(client-server): implement room tag endpoints and general JSON double support

* Mon Jun 22 2026 James Chapman <claude@ping.me.uk> - 0.9.17-1
- feat(homeserver): implement Matrix space hierarchy endpoints

* Sun Jun 21 2026 James Chapman <claude@ping.me.uk> - 0.9.16-1
- fix(media): media download and thumbnail endpoints no longer 404 on query parameters and now return raw bytes with Content-Type

* Sun Jun 21 2026 James Chapman <claude@ping.me.uk> - 0.9.14-1
- test(database): add more direct persistence-helper coverage

* Sun Jun 21 2026 James Chapman <claude@ping.me.uk> - 0.9.10-1
- fix(sync): MSC4186 sliding sync long-poll no longer returns early when only another user's device keys were uploaded
- test(sync): add BDD test verifying sliding sync spurious-wakeup suppression

* Sun Jun 21 2026 James Chapman <claude@ping.me.uk> - 0.9.9-1
- fix(sync): incremental MSC4186 sliding sync no longer returns unchanged rooms, ending the Element X tight-poll loop
- test(sync): add BDD unit tests for build_room_response incremental required_state filtering

* Sun Jun 21 2026 James Chapman <claude@ping.me.uk> - 0.9.8-1
- test(client-server): add joined_members and presence route coverage for current-member gates, profile shaping, defaults, and sync delivery

* Sun Jun 21 2026 James Chapman <claude@ping.me.uk> - 0.9.7-1
- fix(sync): route POST /_matrix/client/unstable/org.matrix.simplified_msc3575/sync to the MSC4186 handler for matrix-rust-sdk (Element X) compatibility

* Sat Jun 20 2026 James Chapman <claude@ping.me.uk> - 0.9.6-1
- fix coverage reporting to exclude src/main.cpp and count only Merovingian public headers
- add tooling guards and sliding sync unit coverage for room-list and extension paths

* Fri Jun 20 2026 James Chapman <claude@ping.me.uk> - 0.9.5-1
- fix(rooms): GET/POST publicRooms?server= now proxies to remote homeserver via federation
* Sat Jun 20 2026 James Chapman <claude@ping.me.uk> - 0.9.4-1
- feat(sync): add MSC4186 Simplified Sliding Sync (POST /_matrix/client/unstable/org.matrix.msc4186/sync)
* Sat Jun 20 2026 James Chapman <claude@ping.me.uk> - 0.9.3-1
- fix(sync): server now respects client-requested timeout; defaults to 20 s when omitted
- fix(log): promote major auth and server lifecycle events from DEBUG to INFO

* Fri Jun 20 2026 James Chapman <claude@ping.me.uk> - 0.9.2-1
- fix(auth): access tokens no longer silently expire for clients that did not opt into refresh tokens

* Fri Jun 19 2026 James Chapman <claude@ping.me.uk> - 0.9.1-1
- Beta milestone: promote from pre-beta (0.8.x) to beta phase.
