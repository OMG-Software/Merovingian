// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

namespace merovingian::net
{

// The one TLS 1.2-and-below cipher list of every TLS endpoint (ADR-0880, CASA 4.1.1, NIST SP 800-52r2): the
// listener (`make_tls_server_context`, `SSL_CTX_set_cipher_list`), the outbound HTTP client
// (`configure_security_options`) and the SMTP client (`CURLOPT_SSL_CIPHER_LIST`). Authenticated ephemeral key
// exchange (ECDHE or DHE) with an AEAD cipher only: no plain-RSA key exchange (no forward secrecy, security audit
// L-04), no CBC suite and no HMAC-SHA1 record MAC. TLS 1.3 suites are not governed by this list; every endpoint
// leaves them at OpenSSL's defaults, all of which are AEAD with forward secrecy. OpenSSL syntax, which OpenSSL and
// LibreSSL read the same way. No setting changes it; never write a second copy.
inline constexpr char const* const tls12_cipher_list =
    "ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:!aNULL:!MD5:!RC4:!3DES:!RSA:!SHA1";

} // namespace merovingian::net
