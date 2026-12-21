# The TLS 1.3 floor is pinned in each client's code, and TLS 1.3's suites are the library's

* Status: accepted
* Date: 2026-12-21

Technical Story: CASA gap G4 (requirements 4.1.1 and 7.1.1), which enforces
[ADR-0880](0880-tls-1-3-is-the-minimum-on-every-connection.md) in code.

## Context and Problem Statement

ADR-0880 makes TLS 1.3 the minimum on every connection. The code reaches TLS through three libraries: OpenSSL for
the listener, libcurl for the shared outbound client and SMTP, and libpq for PostgreSQL. Each has its own way to set
a floor, its own default and, for libcurl and libpq, settings from the environment or the connection string. Where is
the floor set, and what decides the TLS 1.3 cipher suites?

## Decision Drivers

* The floor must hold on every platform the project supports, whatever the library's default or a system-wide
  OpenSSL configuration says.
* A floor that cannot be set must stop the connection, never fall back to the library's default.
* libcurl can be built against several TLS backends; an option one backend lacks returns `CURLE_NOT_BUILT_IN`.
* libpq takes `ssl_min_protocol_version` from the connection string, from `PGSSLMINPROTOCOLVERSION`, or from its
  compiled-in default, which is TLS 1.2.

## Considered Options

* Pin the version in each client's code; leave TLS 1.3's suites to the library.
* Pin the version and also name TLS 1.3's suites (`SSL_CTX_set_ciphersuites`, `CURLOPT_TLS13_CIPHERS`).
* Rely on the operator's system configuration (OpenSSL's `MinProtocol`, a libpq connection string that sets the floor).

## Decision Outcome

Chosen option: "pin the version in each client's code; leave TLS 1.3's suites to the library", because it holds
whatever the system configuration is and adds no option a TLS backend may not offer.

* The listener (`make_tls_server_context`) calls `SSL_CTX_set_min_proto_version(TLS1_3_VERSION)`; a failure refuses
  to build the context.
* The shared outbound client (`configure_security_options`) and SMTP (`configure_session`) set `CURLOPT_SSLVERSION`
  to `CURL_SSLVERSION_TLSv1_3`; a failed setopt sends nothing.
* Every PostgreSQL connection is opened with `ssl_min_protocol_version=TLSv1.3`, added by
  `postgresql_connection_parameters` after the options of the connection string, so the environment and libpq's
  default never apply. `validate_postgresql_conninfo` refuses a connection string whose `ssl_min_protocol_version` or
  `ssl_max_protocol_version` is anything but `TLSv1.3`, local or remote, an empty value included: a string may repeat
  the floor, never move it.
  The floor has no effect on a connection that uses no TLS (a local socket, or `sslmode=disable` to a local host).
* TLS 1.3's suites are the library's defaults. Every TLS 1.3 suite is an AEAD suite with ephemeral key exchange, so
  none is weak in the way the TLS 1.2 list guards against. OpenSSL enables `TLS_AES_256_GCM_SHA384`,
  `TLS_CHACHA20_POLY1305_SHA256` and `TLS_AES_128_GCM_SHA256` by default.
* The listener keeps its TLS 1.2 cipher list (`ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:...`). With the floor at
  TLS 1.3 it governs nothing, but if the floor were ever lowered by mistake only those suites would be offered, and
  CASA 4.1.1 names the test of that list as evidence. The clients set no TLS 1.2 list: with the floor at TLS 1.3 it
  would be dead code in two more places.

### Positive Consequences

* One call per client sets the floor, and a test against a TLS 1.2-only peer proves each one.
* No TLS backend option beyond the version floor, which every backend the project builds with supports.

### Negative Consequences

* The TLS 1.3 suites follow the library. A system OpenSSL configuration could enable `TLS_AES_128_CCM_8_SHA256`
  (a short authentication tag) or narrow the list; NIST SP 800-52r2 allows every TLS 1.3 suite it can enable.
* A connection string that sets `ssl_min_protocol_version=TLSv1.2` for a local PostgreSQL server, which used to be
  accepted, is now refused at start.

## Pros and Cons of the Options

### Also name TLS 1.3's suites

* Good, because the suites would not depend on the system configuration.
* Bad, because `CURLOPT_TLS13_CIPHERS` is not available with every libcurl TLS backend; where it is not, the
  fail-closed rule would stop every outbound request. The names also differ between backends.

### Rely on the system configuration

* Good, because no code changes.
* Bad, because the floor would then depend on each host's OpenSSL and libpq setup, which the project does not control
  and cannot test; the minimal worker environment does not inherit libpq's environment either.

## Links

* Refines [ADR-0880](0880-tls-1-3-is-the-minimum-on-every-connection.md)
* Related: [ADR-0220](0220-smtp-goes-through-libcurl-with-tls-required-except-to-a-loopback-literal.md) for SMTP's TLS requirement
* Related: [ADR-0881](0881-cleartext-application-service-hosts-stay-for-local-backends-only.md) for the cleartext application-service hosts
