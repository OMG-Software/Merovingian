// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <optional>
#include <string>

namespace merovingian::config
{

struct RegistrationSecurityConfig final
{
    bool enabled{false};
    bool require_token{true};
    // Tests only (ADR-0886): a registration token `start_runtime` stores as an ordinary one (24-hour lifetime, no use
    // limit) unless the store already holds it, so a test can register with a known token. Config parsing has no key
    // that sets it: a server started from a configuration file never seeds a token. Production code never sets it.
    std::string test_seed_token{};
    // ADR-0232: `require_token=false` with `enabled=true` is a startup error
    // unless this is set. Open registration still uses UIA, with the single
    // stage m.login.dummy.
    bool allow_open_registration{false};
    // ADR-0891: the path a configuration still gives for the retired `security.registration.token_file` key. The
    // server never reads the file; `start_runtime` announces the key at CRITICAL on every start so the operator
    // removes it. Empty optional when the key is absent.
    std::optional<std::string> retired_token_file{};
};

} // namespace merovingian::config
