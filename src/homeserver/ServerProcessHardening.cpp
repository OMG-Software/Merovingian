// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/ServerProcessHardening.hpp"

#include "merovingian/homeserver/TestOnlyProcessHardening.hpp"
#include "merovingian/platform/RuntimeHardening.hpp"
#include "merovingian/platform/SeccompHardening.hpp"

#include <tuple>

namespace merovingian::homeserver
{

auto harden_server_process() -> bool
{
    // Refuse before anything is hardened, so a test process is never hardened.
    if (server_start_refused_for_unhardened_process())
    {
        return false;
    }

    // Apply the seccomp-bpf syscall allowlist before listeners bind. On non-Linux
    // or kernels without CONFIG_SECCOMP_FILTER this is a no-op; the self-check
    // probe will then report `unknown` rather than `enabled`.
    std::ignore = platform::apply_seccomp_filter();

#ifdef __linux__
    // Apply Linux runtime controls (core-dump policy, no_new_privs, capability
    // bounding) before the gate self-check so their probes report `enabled`.
    // start_client_server() also calls apply_runtime_hardening_controls(); the
    // double call is idempotent.
    std::ignore = platform::apply_runtime_hardening_controls(platform::default_linux_hardening_profile());
#endif
    return true;
}

} // namespace merovingian::homeserver
