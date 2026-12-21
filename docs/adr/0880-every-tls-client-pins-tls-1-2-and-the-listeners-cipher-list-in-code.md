# Every TLS client pins TLS 1.2 and the listener's cipher list in code, with no setting

* Status: accepted
* Date: 2026-12-21

Technical Story: CASA v2.1.1 gap G4 (requirements 4.1.1 and 7.1.1; ASVS 4.0.3 9.1.1 to 9.1.3), recorded by
[ADR-0879](0879-casa-is-the-security-minimum-and-the-pr-author-checks-every-change-against-it.md).

## Context and Problem Statement

The listener (`make_tls_server_context`, `src/homeserver/Tls.cpp`) has enforced TLS 1.2 or later and a list of
forward-secret AEAD suites since security audit L-04. The shared outbound client (`configure_security_options`,
`src/http/OutboundClient.cpp`) set neither, so federation, push gateways, identity servers, application services,
LiveKit, the policy server and URL previews took whatever the linked libcurl and OpenSSL allow by default. The SMTP
client pinned TLS 1.2 but no cipher list. Those defaults differ by platform and version: OpenSSL 3 refuses TLS 1.1 at
its default security level, LibreSSL and OpenSSL 1.1.1 did not, and every one of them still offers plain-RSA key
exchange and CBC suites in TLS 1.2. CASA's test guide checks for the NIST SP 800-52r2 configuration. Where should the
outbound floor come from, and may an operator change it?

## Decision Drivers

* The floor must be the same on every supported platform, whatever its libraries' defaults.
* A connection this server opens must not be weaker than one it accepts.
* The CASA minimum forbids a new switch that loosens a control (ADR-0879).
* A setopt that fails must not leave a request running on the defaults.

## Considered Options

* Keep the library defaults for outbound connections.
* Pin TLS 1.2 and one cipher list in code, shared by the listener, the outbound client and SMTP.
* Pin them in code, and let the operator override them in the configuration.
* Require TLS 1.3 for outbound connections.

## Decision Outcome

Chosen option: "pin TLS 1.2 and one cipher list in code, shared by every TLS endpoint", because it gives every
platform the same floor, makes no connection weaker than the listener's, and adds no switch.

* `net::tls12_cipher_list` (`include/merovingian/net/TlsCipherPolicy.hpp`) is the one TLS 1.2-and-below cipher list:
  `ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:!aNULL:!MD5:!RC4:!3DES:!RSA:!SHA1`. The listener gives it to
  `SSL_CTX_set_cipher_list`, the outbound client and the SMTP client give it to `CURLOPT_SSL_CIPHER_LIST`. A change to
  it changes all three; never write a second copy.
* The outbound client sets `CURLOPT_SSLVERSION` to `CURL_SSLVERSION_TLSv1_2` (a minimum; the maximum is the
  library's newest) and the cipher list in `configure_security_options`, with peer and host verification. If any of
  them fails, the request fails with `network_error` before a byte is sent. The SMTP client already pinned the version
  and now sets the list in the same group of options, which also fails closed.
* TLS 1.3 suites stay at OpenSSL's defaults on every endpoint (`SSL_CTX_set_ciphersuites` and `CURLOPT_TLS13_CIPHERS`
  are not called), as the listener has always done. All of them are AEAD with forward secrecy.
* No configuration key, build option or environment variable changes the version or the list.
* The list is in OpenSSL syntax. The packages link libcurl against OpenSSL or LibreSSL (`libcurl4-openssl-dev`, the
  `--with-openssl` wrap). With another libcurl TLS backend the list is read differently; that is not supported.

### Positive Consequences

* A peer that offers only TLS 1.0 or 1.1, or only plain-RSA or CBC suites in TLS 1.2, is refused on every platform.
  `tests/integration/test_federation_outbound_flow.cpp` proves it against such peers, and a TLS 1.2-only peer with a
  forward-secret AEAD suite still works.
* `tests/unit/test_http_connection_guard.cpp` proves the listener refuses a TLS 1.0 or 1.1 handshake at OpenSSL
  security level 0, so the version floor in code, not the library's level, is what refuses it.

### Negative Consequences

* A federation peer, push gateway, identity server, application service or SMTP relay that offers only plain-RSA or
  CBC suites in TLS 1.2, and no TLS 1.3, can no longer be reached. Such a server is already outside NIST SP 800-52r2.
* On OpenSSL 3 the TLS 1.1 refusal would also come from the library's default security level, so the outbound TLS 1.1
  scenario passes there even without the pin. The weak-suite scenarios are the ones that fail without it.
* `ECDHE+CHACHA20` (and OpenSSL's default TLS 1.3 ChaCha20 suite) is not on the NIST SP 800-52r2 list, which names
  only AES-GCM and AES-CCM. It is kept because it is a forward-secret AEAD suite and was already on the listener's
  list; dropping it is a separate decision.

## Pros and Cons of the Options

### Keep the library defaults

* Good, because nothing changes.
* Bad, because the floor differs by platform and every default accepts plain-RSA and CBC suites, which CASA 4.1.1 and
  the listener's own rule refuse.

### Pin in code, with an operator override

* Good, because an operator could reach a legacy peer.
* Bad, because it is a new switch that loosens a control, which the CASA minimum forbids without the owner's
  agreement, and a weaker list would then apply to every outbound destination at once.

### Require TLS 1.3 outbound

* Good, because TLS 1.3 has only AEAD, forward-secret suites.
* Bad, because many Matrix servers, push gateways and SMTP relays still speak only TLS 1.2, and CASA and NIST SP
  800-52r2 accept TLS 1.2 with these suites.

## Links

* Refines security audit L-04 (the listener's cipher list), now shared through `net::tls12_cipher_list`.
* Related: [ADR-0220](0220-smtp-goes-through-libcurl-with-tls-required-except-to-a-loopback-literal.md) (SMTP pins TLS 1.2).
* Related: [ADR-0881](0881-cleartext-application-service-hosts-stay-for-local-backends-only.md).
