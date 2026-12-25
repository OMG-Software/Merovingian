// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/core/FileDescriptor.hpp"
#include "merovingian/platform/HardeningSelfCheck.hpp"
#include "merovingian/platform/HardeningStatus.hpp"
#include "merovingian/platform/SeccompProbeResult.hpp"
#include "merovingian/platform/SeccompHardening.hpp"

#include <catch2/catch_test_macros.hpp>

#ifdef __linux__
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/seccomp.h>
#include <linux/sockios.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <csignal>
#include <cstdint>
#include <cstdlib>
#include <tuple>
#include <utility>

// #428: personality() is allowed in the seccomp allowlist only for
// ThreadSanitizer builds (which call personality(ADDR_NO_RANDOMIZE) during
// worker startup after exec); production builds must not carry it, since it
// would let an attacker with arbitrary code execution disable ASLR. Mirrors
// the sanitizer-detection pattern in media/thumbnail_worker_main.cpp. Scoped
// to __linux__ (like the scenarios that use it below): seccomp is Linux-only,
// so on other platforms this constant is unused and -Werror would reject it.
#if defined(__has_feature)
#if __has_feature(thread_sanitizer)
constexpr bool tsan_build = true;
#else
constexpr bool tsan_build = false;
#endif
#elif defined(__SANITIZE_THREAD__)
constexpr bool tsan_build = true;
#else
constexpr bool tsan_build = false;
#endif
#endif

SCENARIO("seccomp hardening check maps probe results to the correct status", "[platform][hardening][seccomp]")
{
    GIVEN("a probe result indicating the filter is active")
    {
        auto const result = merovingian::platform::SeccompProbeResult{.probed = true, .seccomp_active = true};

        WHEN("the check is derived from the probe")
        {
            auto const check = merovingian::platform::seccomp_check_from_probe(result);

            THEN("the check is enabled")
            {
                REQUIRE(check.status == merovingian::platform::HardeningStatus::enabled);
                REQUIRE(check.note.empty());
            }
        }
    }

    GIVEN("a probe result where the probe ran but no filter is active")
    {
        auto const result = merovingian::platform::SeccompProbeResult{.probed = true, .seccomp_active = false};

        WHEN("the check is derived from the probe")
        {
            auto const check = merovingian::platform::seccomp_check_from_probe(result);

            THEN("the check is unknown with a non-empty note")
            {
                REQUIRE(check.status == merovingian::platform::HardeningStatus::unknown);
                REQUIRE_FALSE(check.note.empty());
            }
        }
    }

    GIVEN("a probe result where the probe could not run")
    {
        auto const result = merovingian::platform::SeccompProbeResult{.probed = false, .seccomp_active = false};

        WHEN("the check is derived from the probe")
        {
            auto const check = merovingian::platform::seccomp_check_from_probe(result);

            THEN("the check is unknown")
            {
                REQUIRE(check.status == merovingian::platform::HardeningStatus::unknown);
            }
        }
    }

    GIVEN("any probe result")
    {
        auto const active = merovingian::platform::SeccompProbeResult{.probed = true, .seccomp_active = true};
        auto const inactive = merovingian::platform::SeccompProbeResult{.probed = true, .seccomp_active = false};
        auto const unprobed = merovingian::platform::SeccompProbeResult{.probed = false, .seccomp_active = false};

        WHEN("checks are derived from each result")
        {
            auto const check_active = merovingian::platform::seccomp_check_from_probe(active);
            auto const check_inactive = merovingian::platform::seccomp_check_from_probe(inactive);
            auto const check_unprobed = merovingian::platform::seccomp_check_from_probe(unprobed);

            THEN("the check is never disabled")
            {
                auto constexpr disabled = merovingian::platform::HardeningStatus::disabled;
                REQUIRE(check_active.status != disabled);
                REQUIRE(check_inactive.status != disabled);
                REQUIRE(check_unprobed.status != disabled);
            }
        }
    }
}

#ifndef __linux__
SCENARIO("seccomp probe reports not-probed on non-Linux platforms", "[platform][hardening][seccomp][bsd][portable]")
{
    GIVEN("a non-Linux platform with no seccomp-bpf support")
    {
        WHEN("the seccomp status is probed")
        {
            auto const result = merovingian::platform::probe_seccomp_status();

            THEN("the probe reports not-probed, not an error and not active")
            {
                // /proc/self/status does not exist on BSD or other non-Linux
                // systems. probe_seccomp_status must gracefully return
                // probed=false rather than crashing, and seccomp_active must
                // be false because seccomp-bpf only exists on Linux.
                REQUIRE_FALSE(result.probed);
                REQUIRE_FALSE(result.seccomp_active);
            }
        }

        WHEN("the probe result is mapped to a HardeningCheck")
        {
            auto const result = merovingian::platform::probe_seccomp_status();
            auto const check = merovingian::platform::seccomp_check_from_probe(result);

            THEN("the check is unknown — never disabled")
            {
                // On BSD and other non-Linux targets seccomp maps to `unknown`;
                // seccomp-bpf simply does not exist on this OS and unknown is the
                // correct signal. There is no alpha-exception status.
                REQUIRE(check.status == merovingian::platform::HardeningStatus::unknown);
                REQUIRE(check.status != merovingian::platform::HardeningStatus::disabled);
                REQUIRE_FALSE(check.note.empty());
            }
        }
    }
}
#endif // !__linux__

#ifdef __linux__
SCENARIO("seccomp probe reads /proc/self/status successfully on Linux", "[platform][hardening][seccomp][linux]")
{
    GIVEN("a Linux process running the test binary")
    {
        WHEN("the seccomp status is probed")
        {
            auto const result = merovingian::platform::probe_seccomp_status();

            THEN("the probe succeeds and returns a definitive seccomp_active value")
            {
                // probed == true means /proc/self/status was read successfully and
                // the Seccomp: field was parsed. seccomp_active reflects the actual
                // runtime environment — true in Docker containers (Docker's default
                // seccomp profile is active), false on bare hosts without a filter.
                // We do not apply apply_seccomp_filter() here because that would
                // permanently alter the test process's syscall table.
                REQUIRE(result.probed);
                // seccomp_active is environment-dependent; no assertion on its value.
            }
        }
    }
}

SCENARIO("Only the main seccomp profile permits descriptor-bound owner-only database permissions",
         "[platform][seccomp][linux][sqlite-mode]")
{
    GIVEN("a private descriptor and the main, federation and decoder profiles")
    {
        auto file = merovingian::core::FileDescriptor{static_cast<int>(::syscall(__NR_memfd_create, "sqlite-mode", 0))};
        REQUIRE(file.valid());
        REQUIRE(::fchmod(file.get(), 0600) == 0);

        WHEN("each profile attempts owner-only and broader permission changes")
        {
            THEN("only main can set exactly 0600 and neither worker gains metadata mutation")
            {
                for (auto const profile : std::array{0, 1, 2})
                {
                    for (auto const mode : std::array<mode_t, 4>{0600, 0644, 0666, 04777})
                    {
                        CAPTURE(profile, mode);
                        auto const pid = ::fork();
                        REQUIRE(pid >= 0);
                        if (pid == 0)
                        {
                            auto const installed =
                                profile == 0
                                    ? merovingian::platform::apply_seccomp_filter_with_default(SECCOMP_RET_KILL_PROCESS)
                                : profile == 1 ? merovingian::platform::apply_worker_seccomp_filter_with_default(
                                                     SECCOMP_RET_KILL_PROCESS)
                                               : merovingian::platform::apply_decoder_seccomp_filter_with_default(
                                                     SECCOMP_RET_KILL_PROCESS);
                            if (!installed)
                            {
                                ::syscall(__NR_exit_group, 20);
                                __builtin_unreachable();
                            }
                            auto const result = ::fchmod(file.get(), mode);
                            ::syscall(__NR_exit_group, result == 0 ? 0 : 21);
                            __builtin_unreachable();
                        }
                        auto status = int{};
                        REQUIRE(::waitpid(pid, &status, 0) == pid);
                        if (profile == 0 && mode == 0600)
                        {
                            REQUIRE(WIFEXITED(status));
                            REQUIRE(WEXITSTATUS(status) == 0);
                        }
                        else
                        {
                            REQUIRE(WIFSIGNALED(status));
                            REQUIRE(WTERMSIG(status) == SIGSYS);
                        }
                        struct stat metadata
                        {
                        };
                        REQUIRE(::fstat(file.get(), &metadata) == 0);
                        REQUIRE((metadata.st_mode & 07777) == 0600);
                    }
                }
            }
        }
    }
}

// ADR-0731: main spawns the federation worker with POSIX_SPAWN_SETSID and the decoder's forked child calls setsid()
// before exec. Both run under main's filter, which a child keeps across fork and exec, so main's profile must admit it;
// without it the kernel killed every worker start and every thumbnail decode with SIGSYS.
SCENARIO("Main's seccomp profile lets a spawned child leave the server's session",
         "[platform][seccomp][linux][worker_session]")
{
    GIVEN("a child of a process that is not a process group leader")
    {
        WHEN("the child installs main's profile with a kill default and calls setsid")
        {
            auto const pid = ::fork();
            REQUIRE(pid >= 0);
            if (pid == 0)
            {
                if (!merovingian::platform::apply_seccomp_filter_with_default(SECCOMP_RET_KILL_PROCESS))
                {
                    ::syscall(__NR_exit_group, 20);
                    __builtin_unreachable();
                }
                auto const session = ::setsid();
                ::syscall(__NR_exit_group, session == ::getpid() ? 0 : 21);
                __builtin_unreachable();
            }
            auto status = int{};
            REQUIRE(::waitpid(pid, &status, 0) == pid);

            THEN("the call is admitted and the child leads a session of its own")
            {
                INFO("signalled=" << WIFSIGNALED(status) << " signal=" << (WIFSIGNALED(status) ? WTERMSIG(status) : 0));
                REQUIRE(WIFEXITED(status));
                REQUIRE(WEXITSTATUS(status) == 0);
            }
        }
    }
}

SCENARIO("Inherited main seccomp permits only the private creation mask before worker hardening",
         "[platform][seccomp][linux][worker-private-mask]")
{
    GIVEN("a subprocess that must set its mask before installing its own worker profile")
    {
        WHEN("each profile receives private and non-private umask requests")
        {
            THEN("main admits exactly 0077 while hardened workers admit no mask changes")
            {
                for (auto const profile : std::array{0, 1, 2})
                {
                    for (auto const mask : std::array<mode_t, 4>{0077, 0000, 0022, 0777})
                    {
                        CAPTURE(profile, mask);
                        auto const pid = ::fork();
                        REQUIRE(pid >= 0);
                        if (pid == 0)
                        {
                            std::ignore = ::umask(0000);
                            auto const installed =
                                profile == 0
                                    ? merovingian::platform::apply_seccomp_filter_with_default(SECCOMP_RET_KILL_PROCESS)
                                : profile == 1 ? merovingian::platform::apply_worker_seccomp_filter_with_default(
                                                     SECCOMP_RET_KILL_PROCESS)
                                               : merovingian::platform::apply_decoder_seccomp_filter_with_default(
                                                     SECCOMP_RET_KILL_PROCESS);
                            if (!installed)
                            {
                                ::syscall(__NR_exit_group, 20);
                                __builtin_unreachable();
                            }
                            auto const previous = ::umask(mask);
                            auto const observed = ::umask(0077);
                            ::syscall(__NR_exit_group, previous == 0 && observed == 0077 ? 0 : 21);
                            __builtin_unreachable();
                        }
                        auto status = int{};
                        REQUIRE(::waitpid(pid, &status, 0) == pid);
                        if (profile == 0 && mask == 0077)
                        {
                            REQUIRE(WIFEXITED(status));
                            REQUIRE(WEXITSTATUS(status) == 0);
                        }
                        else
                        {
                            REQUIRE(WIFSIGNALED(status));
                            REQUIRE(WTERMSIG(status) == SIGSYS);
                        }
                    }
                }
            }
        }
    }
}

namespace
{
// ISO-8: how a forked child running the real worker profile fared when it
// asked for one socket. Exit 0 is a descriptor, exit 1 is EAFNOSUPPORT, from
// the filter or from a host without the family, exit 2 is EINVAL, which only
// the kernel answers, and any other result is reported as it happened.
enum class SocketOutcome
{
    opened,
    refused_with_eafnosupport,
    refused_with_einval,
    killed_by_seccomp,
    other,
};

[[nodiscard]] auto worker_profile_socket_outcome(bool pair, int domain, int type, int protocol) -> SocketOutcome
{
    auto const pid = ::fork();
    REQUIRE(pid >= 0);
    if (pid == 0)
    {
        if (!merovingian::platform::apply_worker_seccomp_filter_with_default(SECCOMP_RET_KILL_PROCESS))
        {
            ::syscall(__NR_exit_group, 20);
            __builtin_unreachable();
        }
        auto descriptors = std::array<int, 2>{-1, -1};
        auto const result = pair ? ::syscall(__NR_socketpair, domain, type, protocol, descriptors.data())
                                 : ::syscall(__NR_socket, domain, type, protocol);
        auto const error = errno;
        ::syscall(__NR_exit_group,
                  result >= 0 ? 0 : (error == EAFNOSUPPORT ? 1 : (error == EINVAL ? 2 : 30 + (error % 64))));
        __builtin_unreachable();
    }
    auto status = int{};
    REQUIRE(::waitpid(pid, &status, 0) == pid);
    if (WIFSIGNALED(status))
    {
        return WTERMSIG(status) == SIGSYS ? SocketOutcome::killed_by_seccomp : SocketOutcome::other;
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
    {
        return SocketOutcome::opened;
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 1)
    {
        return SocketOutcome::refused_with_eafnosupport;
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 2)
    {
        return SocketOutcome::refused_with_einval;
    }
    return SocketOutcome::other;
}

// A host may have no IPv6. Only the kernel's own "no such family" counts: any other failure leaves the test to fail.
[[nodiscard]] auto host_lacks_family(int domain) -> bool
{
    auto const descriptor = merovingian::core::FileDescriptor{::socket(domain, SOCK_STREAM, 0)};
    return !descriptor.valid() && errno == EAFNOSUPPORT;
}
} // namespace

SCENARIO("The worker seccomp profile admits only the socket families federation needs",
         "[platform][seccomp][linux][iso8]")
{
    GIVEN("a forked child that installs the real federation worker filter")
    {
        WHEN("it opens the families used for federation, DNS, PostgreSQL and IPC")
        {
            THEN("the filter lets each family through to the kernel, which creates the socket where it has the family")
            {
                // The kernel refuses these type flags with EINVAL before it looks the family up, so the answer shows
                // that the filter admitted the family even on a host without IPv6.
                constexpr auto invalid_type = SOCK_STREAM | 0x100;
                for (auto const domain : std::array{AF_UNIX, AF_INET, AF_INET6})
                {
                    CAPTURE(domain);
                    REQUIRE(worker_profile_socket_outcome(false, domain, invalid_type, 0) ==
                            SocketOutcome::refused_with_einval);
                    if (domain == AF_INET6 && host_lacks_family(domain))
                    {
                        continue;
                    }
                    REQUIRE(worker_profile_socket_outcome(false, domain, SOCK_STREAM, 0) == SocketOutcome::opened);
                    REQUIRE(worker_profile_socket_outcome(false, domain, SOCK_DGRAM, 0) == SocketOutcome::opened);
                }
                REQUIRE(worker_profile_socket_outcome(true, AF_UNIX, SOCK_STREAM, 0) == SocketOutcome::opened);
            }
        }
        WHEN("glibc's address-selection probe asks for a routing netlink socket")
        {
            THEN("the call fails with EAFNOSUPPORT, which glibc falls back from, rather than killing the worker")
            {
                REQUIRE(worker_profile_socket_outcome(false, AF_NETLINK, SOCK_RAW, 0) ==
                        SocketOutcome::refused_with_eafnosupport);
                REQUIRE(worker_profile_socket_outcome(false, AF_NETLINK, SOCK_DGRAM, 15) ==
                        SocketOutcome::refused_with_eafnosupport);
            }
        }
        WHEN("it asks for any other socket family")
        {
            THEN("the worker is killed by seccomp")
            {
                // AF_ALG (38) is the audit's example: kernel crypto sockets are
                // reachable attack surface a federation worker never needs.
                for (auto const domain : std::array{38, AF_PACKET, 40, AF_APPLETALK, AF_UNSPEC})
                {
                    CAPTURE(domain);
                    REQUIRE(worker_profile_socket_outcome(false, domain, SOCK_DGRAM, 0) ==
                            SocketOutcome::killed_by_seccomp);
                }
                REQUIRE(worker_profile_socket_outcome(false, AF_INET | 0x100, SOCK_STREAM, 0) ==
                        SocketOutcome::killed_by_seccomp);
            }
        }
        WHEN("it asks for a socket pair outside AF_UNIX")
        {
            THEN("the worker is killed by seccomp")
            {
                REQUIRE(worker_profile_socket_outcome(true, AF_INET, SOCK_STREAM, 0) ==
                        SocketOutcome::killed_by_seccomp);
                REQUIRE(worker_profile_socket_outcome(true, 38, SOCK_SEQPACKET, 0) == SocketOutcome::killed_by_seccomp);
            }
        }
    }
}

SCENARIO("seccomp filter allows SQLite journal ops and blocks privilege-escalation syscalls",
         "[platform][hardening][seccomp][linux]")
{
    GIVEN("the seccomp allowlist constants")
    {
        WHEN("the default action is queried")
        {
            auto const action = merovingian::platform::seccomp_default_action();

            THEN("it is SECCOMP_RET_KILL_PROCESS (fail-closed)")
            {
                REQUIRE(action == static_cast<std::uint32_t>(SECCOMP_RET_KILL_PROCESS));
            }
        }

        WHEN("common I/O and directory-creation syscalls are checked")
        {
            THEN("read, write, openat, and mkdirat are allowed")
            {
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(__NR_read));
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(__NR_write));
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(__NR_openat));
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(__NR_mkdirat));
            }
        }

        WHEN("SQLite journal and WAL syscalls are checked")
        {
            THEN("ftruncate, unlink, unlinkat, rename, renameat, statfs, fstatfs, and fallocate are allowed")
            {
                // SQLite DELETE journal mode calls unlinkat to remove the journal
                // on commit, ftruncate during rollback and WAL checkpoint, and
                // rename/renameat in some commit paths. fstatfs/statfs is used
                // early in WAL-mode open to probe device sector size. fallocate
                // is issued by glibc's posix_fallocate on filesystems that support it.
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(__NR_ftruncate));
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(__NR_unlink));
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(__NR_unlinkat));
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(__NR_rename));
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(__NR_renameat));
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(__NR_fstatfs));
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(__NR_statfs));
#ifdef __NR_fallocate
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(__NR_fallocate));
#endif
            }
        }

        WHEN("glibc per-CPU and memory-barrier syscalls are checked")
        {
            THEN("rseq, membarrier, and getcpu are allowed")
            {
                // glibc 2.35+ registers a per-thread rseq area after fork() and
                // uses rseq in the malloc per-CPU cache on 2.36+. membarrier is
                // used in the malloc fast path on SMP systems. getcpu feeds the
                // per-CPU TLS cache. All three are blocked by default in a tight
                // filter and must be explicitly allowed.
#ifdef __NR_rseq
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(__NR_rseq));
#endif
#ifdef __NR_membarrier
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(__NR_membarrier));
#endif
#ifdef __NR_getcpu
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(__NR_getcpu));
#endif
            }
        }

        WHEN("privilege-modification filesystem syscalls are checked")
        {
            THEN("chmod, fchmod, fchmodat, umask, mkdir, and truncate are not unconditionally allowed")
            {
                // Arbitrary permissions, ownership, and umask remain denied;
                // fchmod is restricted to 0600 and tested against the kernel above.
                // truncate (path-based) is blocked; only the fd-based
                // ftruncate (needed by SQLite) is permitted.
                REQUIRE_FALSE(merovingian::platform::seccomp_is_syscall_allowed(__NR_chmod));
                REQUIRE_FALSE(merovingian::platform::seccomp_is_syscall_allowed(__NR_fchmod));
                REQUIRE_FALSE(merovingian::platform::seccomp_is_syscall_allowed(__NR_fchmodat));
                REQUIRE_FALSE(merovingian::platform::seccomp_is_syscall_allowed(__NR_umask));
                REQUIRE_FALSE(merovingian::platform::seccomp_is_syscall_allowed(__NR_mkdir));
                REQUIRE_FALSE(merovingian::platform::seccomp_is_syscall_allowed(__NR_truncate));
            }
        }

        WHEN("glibc 2.35+ per-thread syscalls are checked by numeric value regardless of build-time kernel headers")
        {
            THEN("rseq, membarrier, getcpu, and futex_waitv are always present on x86_64 and aarch64")
            {
                // glibc 2.35+ registers a per-thread rseq area after fork() and uses rseq
                // inside the malloc per-CPU cache (2.36+). membarrier is issued in the malloc
                // fast path on SMP systems. getcpu feeds the per-CPU TLS cache.
                // futex_waitv (Linux 5.16) is used by newer condition-variable implementations.
                // Builds against older kernel headers (e.g. Ubuntu 18.04, Linux 4.15) will not
                // define __NR_rseq, __NR_membarrier, __NR_getcpu, or __NR_futex_waitv, so the
                // filter must include them via unconditional numeric fallbacks — exactly as was
                // done for clone3 (435), close_range (436), and faccessat2 (439) in v0.10.6.
                // Without these, the first pthread_create after seccomp installation kills the
                // process via SECCOMP_RET_KILL_PROCESS because glibc's thread init calls rseq.
#if defined(__x86_64__)
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(334)); // rseq
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(324)); // membarrier
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(309)); // getcpu
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(449)); // futex_waitv
#elif defined(__aarch64__)
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(293)); // rseq
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(283)); // membarrier
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(168)); // getcpu
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(449)); // futex_waitv
#endif
            }
        }

        WHEN("modern Linux syscalls needed by glibc 2.34+ on Fedora are checked")
        {
            THEN("clone3, close_range, and faccessat2 are always allowed on x86_64 and aarch64")
            {
                // glibc 2.34+ uses clone3 (435) for pthread_create and posix_spawn.
                // glibc 2.34+ posix_spawn uses close_range (436) in the child to close
                // inherited file descriptors before exec; the child inherits this filter.
                // glibc 2.33+ uses faccessat2 (439) for faccessat() with AT_SYMLINK_NOFOLLOW
                // on kernels >= 5.8. These must always be present regardless of what
                // __NR_* macros the build-time kernel headers define — binaries built on
                // WSL2 / Ubuntu 20.04 (kernel headers 5.4) would otherwise omit them,
                // causing SIGSYS crashes on modern Fedora/Ubuntu hosts at the first
                // pthread_create or posix_spawn call after seccomp is applied.
#if defined(__x86_64__) || defined(__aarch64__)
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(435)); // clone3
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(436)); // close_range
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(439)); // faccessat2
#endif
            }
        }

        WHEN("the expected architecture is queried")
        {
            auto const expected = merovingian::platform::seccomp_expected_architecture();

            THEN("x86_64 and aarch64 builds have an architecture constant; unsupported builds fail closed")
            {
#if defined(__x86_64__)
                REQUIRE(expected.has_value());
                REQUIRE(*expected == static_cast<std::uint32_t>(AUDIT_ARCH_X86_64));
#elif defined(__aarch64__)
                REQUIRE(expected.has_value());
                REQUIRE(*expected == static_cast<std::uint32_t>(AUDIT_ARCH_AARCH64));
#else
                REQUIRE_FALSE(expected.has_value());
#endif
            }
        }
    }
}

SCENARIO("seccomp filter allows ThreadSanitizer worker startup syscalls", "[platform][hardening][seccomp][linux]")
{
    GIVEN("the seccomp allowlist constants")
    {
        WHEN("sanitizer runtime syscalls are checked")
        {
            THEN("personality is allowed only in ThreadSanitizer builds")
            {
                // ThreadSanitizer calls personality(ADDR_NO_RANDOMIZE) in the
                // federation worker after exec to disable ASLR for deterministic
                // shadow-memory layout. The worker inherits the server's seccomp
                // filter, so blocking personality kills the child with SIGSYS.
                // Production (non-TSan) builds must NOT carry this syscall (#428):
                // it would let an attacker with arbitrary code execution disable
                // ASLR, weakening a core exploit mitigation.
#ifdef __NR_personality
                if constexpr (tsan_build)
                {
                    REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(__NR_personality));
                }
                else
                {
                    REQUIRE_FALSE(merovingian::platform::seccomp_is_syscall_allowed(__NR_personality));
                }
#endif
            }
        }
    }
}

SCENARIO("worker seccomp filter denies exec/spawn syscalls but allows the worker runtime set",
         "[platform][hardening][seccomp][worker][linux]")
{
    GIVEN("the worker seccomp allowlist (issue #319)")
    {
        WHEN("the default action is queried")
        {
            THEN("it is SECCOMP_RET_KILL_PROCESS (fail-closed, same as the main filter)")
            {
                REQUIRE(merovingian::platform::worker_seccomp_default_action() ==
                        static_cast<std::uint32_t>(SECCOMP_RET_KILL_PROCESS));
            }
        }
        WHEN("spawn syscalls are checked")
        {
            THEN("execve and execveat are denied — the worker never spawns or execs")
            {
                REQUIRE_FALSE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_execve));
#ifdef __NR_execveat
                REQUIRE_FALSE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_execveat));
#endif
            }
        }
        WHEN("the worker runtime syscall set is checked")
        {
            THEN("I/O, threads, network, mlock, getrandom, and SQLite journal ops are allowed")
            {
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_read));
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_write));
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_openat));
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_close));
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_socket));
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_connect));
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_clone));
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_futex));
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_mlock));
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_getrandom));
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_unlink));
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_ftruncate));
            }
        }
        WHEN("the glibc per-thread syscalls are checked by numeric value")
        {
            THEN("rseq, membarrier, getcpu, futex_waitv, clone3, close_range, and faccessat2 are present")
            {
#if defined(__x86_64__)
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(334)); // rseq
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(324)); // membarrier
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(309)); // getcpu
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(449)); // futex_waitv
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(435)); // clone3
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(436)); // close_range
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(439)); // faccessat2
#elif defined(__aarch64__)
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(293)); // rseq
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(283)); // membarrier
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(168)); // getcpu
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(449)); // futex_waitv
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(435)); // clone3
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(436)); // close_range
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(439)); // faccessat2
#endif
            }
        }
        WHEN("ThreadSanitizer's personality syscall is checked")
        {
            THEN("personality is allowed in the worker filter too, only for ThreadSanitizer builds")
            {
                // #428: production (non-TSan) builds must not carry this
                // syscall in the worker filter either.
#ifdef __NR_personality
                if constexpr (tsan_build)
                {
                    REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_personality));
                }
                else
                {
                    REQUIRE_FALSE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_personality));
                }
#endif
            }
        }
        WHEN("the worker allowlist is compared against the main allowlist")
        {
            THEN("the worker allowlist is a strict subset — execve/execveat are in main but not worker")
            {
                // This guards against drift: every syscall the worker allows the
                // main process must also allow (worker is a subset), and the two
                // spawn syscalls must be present in main but absent in worker.
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(__NR_execve));
                REQUIRE_FALSE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_execve));
#ifdef __NR_execveat
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(__NR_execveat));
                REQUIRE_FALSE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_execveat));
#endif
                // Spot-check that a representative worker-allowed syscall is also
                // main-allowed (subset relationship for these samples).
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(__NR_connect));
                REQUIRE(merovingian::platform::seccomp_is_syscall_allowed(__NR_mlock));
            }
        }
    }
}

// M-08: the thumbnail decoder runs untrusted image data through libpng and
// libjpeg-turbo. The BSD branches of thumbnail_worker_main.cpp::harden()
// confine it with pledge("stdio") / cap_enter(), which grant no filesystem,
// socket, exec or process-creation access. The Linux branch previously
// installed the general server filter, which permits all four. The decoder
// profile is the seccomp equivalent of pledge("stdio"): work on already-open
// descriptors only.
SCENARIO("worker seccomp filter restricts process-control syscalls",
         "[platform][hardening][seccomp][worker][linux][iso-2]")
{
    GIVEN("the worker seccomp allowlist")
    {
        WHEN("signal and resource-limit syscalls are checked")
        {
            THEN("kill, tkill and setrlimit are denied")
            {
                // ISO-2: the worker never needs to send signals to arbitrary
                // processes or change its own resource limits. Allowing these
                // would let a compromised worker manipulate the process table or
                // relax sandbox limits.
                REQUIRE_FALSE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_kill));
#ifdef __NR_tkill
                REQUIRE_FALSE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_tkill));
#endif
#ifdef __NR_setrlimit
                REQUIRE_FALSE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_setrlimit));
#endif
            }

            AND_THEN("tgkill and prlimit64 are listed, for the argument-checked uses the worker needs")
            {
                // The static predicate checks the syscall number only. The
                // installed BPF filter allows tgkill only on the worker's own
                // thread group, and prlimit64 only to read the worker's own
                // limits (glibc's getrlimit(); thread creation needs it). Those
                // argument checks are tested against the real kernel in [iso2],
                // tests/unit/test_worker_hardening_threads.cpp.
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_tgkill));
#ifdef __NR_prlimit64
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_prlimit64));
#endif
            }
        }
    }
}

SCENARIO("decoder seccomp filter confines the thumbnail worker to the stdio "
         "boundary",
         "[platform][hardening][seccomp][linux][media]")
{
    GIVEN("the decoder seccomp allowlist constants")
    {
        WHEN("the default action is queried")
        {
            auto const action = merovingian::platform::decoder_seccomp_default_action();

            THEN("it is SECCOMP_RET_KILL_PROCESS (fail-closed)")
            {
                REQUIRE(action == static_cast<std::uint32_t>(SECCOMP_RET_KILL_PROCESS));
            }
        }

        WHEN("the syscalls a decoder needs on already-open descriptors are "
             "checked")
        {
            THEN("stdio reads and writes, memory management, and exit are allowed")
            {
                // The worker reads the request from stdin and writes the encoded
                // thumbnail to stdout; both descriptors are already open when the
                // filter is installed.
                REQUIRE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_read));
                REQUIRE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_write));
                REQUIRE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_readv));
                REQUIRE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_writev));
                REQUIRE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_lseek));
                REQUIRE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_close));
                REQUIRE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_fstat));
                // libpng and libjpeg-turbo allocate freely while decoding.
                REQUIRE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_mmap));
                REQUIRE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_munmap));
                REQUIRE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_mprotect));
                REQUIRE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_brk));
                REQUIRE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_mremap));
                REQUIRE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_madvise));
                REQUIRE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_exit));
                REQUIRE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_exit_group));
                REQUIRE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_rt_sigreturn));
            }
        }

        WHEN("the glibc malloc fast-path per-thread syscalls are checked")
        {
            THEN("futex, rseq, membarrier, and getcpu are allowed")
            {
                // Same rationale as the main filter: glibc 2.35+ issues rseq,
                // membarrier, and getcpu from inside malloc. Omitting them would
                // kill the worker on the first allocation, not on an escape attempt.
                REQUIRE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_futex));
                REQUIRE(merovingian::platform::decoder_seccomp_is_syscall_allowed(334)); // rseq
                REQUIRE(merovingian::platform::decoder_seccomp_is_syscall_allowed(324)); // membarrier
                REQUIRE(merovingian::platform::decoder_seccomp_is_syscall_allowed(309)); // getcpu
            }
        }

        WHEN("network syscalls are checked")
        {
            THEN("the decoder cannot create or use sockets")
            {
                // A decoder exploit must not be able to exfiltrate media, reach the
                // federation network, or call home. This is the property
                // pledge("stdio") gives on OpenBSD and cap_enter() gives on FreeBSD.
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_socket));
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_socketpair));
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_connect));
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_bind));
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_listen));
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_accept));
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_accept4));
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_sendto));
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_recvfrom));
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_sendmsg));
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_recvmsg));
            }
        }

        WHEN("process-creation syscalls are checked")
        {
            THEN("the decoder cannot exec or fork")
            {
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_execve));
#ifdef __NR_execveat
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_execveat));
#endif
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_clone));
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(435)); // clone3
#ifdef __NR_fork
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_fork));
#endif
#ifdef __NR_vfork
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_vfork));
#endif
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_ptrace));
            }
        }

        WHEN("path-based filesystem syscalls are checked")
        {
            THEN("the decoder cannot open, create, or unlink anything by name")
            {
                // The worker is handed its input on stdin. It never needs to name a
                // file, so opening one is always an escape attempt.
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_openat));
#ifdef __NR_open
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_open));
#endif
#ifdef __NR_openat2
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_openat2));
#endif
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_unlinkat));
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_renameat));
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_mkdirat));
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_chdir));
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_getdents64));
            }
        }

        WHEN("the decoder profile is compared with the federation worker profile")
        {
            THEN("it is strictly tighter - the worker profile permits network and "
                 "process syscalls it denies")
            {
                // Guards against someone "simplifying" the decoder onto the worker
                // filter. The worker legitimately needs sockets and threads for
                // federation HTTP; a media decoder needs neither, and reusing that
                // profile would silently reopen this finding.
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_socket));
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_socket));
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_openat));
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_openat));
                REQUIRE(merovingian::platform::worker_seccomp_is_syscall_allowed(__NR_clone));
                REQUIRE_FALSE(merovingian::platform::decoder_seccomp_is_syscall_allowed(__NR_clone));
            }
        }
    }
}

// Audit run-2, sandbox.decoder-seccomp.fcntl-ioctl-allow-sigio-signal-to-same-uid-processes (ADR-0642) and
// filesystem-process.decoder-seccomp.path-based-stat-allowed (ADR-0643). These run the real installed filter in a
// forked child on the real kernel, because the filter has once allowed everything and passed its tests. A control child
// with no filter makes every call, so a kill below is the filter's doing, not a bad argument's.
namespace
{
enum class FilterProfile
{
    none,
    worker,
    decoder,
};

// ThreadSanitizer starts its background thread again in a forked child, and every filter is installed with TSYNC, so
// the decoder filter covers that thread too. Its sleep (nanosleep) is not on the decoder allowlist: when the thread is
// scheduled after the filter is in place, seccomp kills a child that made only allowed calls. The decoder's children
// are left to the other jobs, which run them on the real filter; the main and worker allowlists both permit the sleep.
// Call it as a statement at the top of a section that forks decoder children (ADR-0852): Catch2 reports a SKIP thrown
// from inside a REQUIRE expression as an unexpected exception, so it must never run from a helper an assertion calls.
auto skip_decoder_children_under_tsan() -> void
{
    if (tsan_build)
    {
        SKIP("ThreadSanitizer's background thread runs under the decoder filter in a forked child");
    }
}

// True when the child that installed `profile` and made `call` survived the call (whatever it returned), false when
// seccomp killed it with SIGSYS. Any other end fails the test.
template <typename Call>
[[nodiscard]] auto child_survives(FilterProfile profile, Call call) -> bool
{
    auto pipe_ends = std::array<int, 2>{-1, -1};
    REQUIRE(::pipe(pipe_ends.data()) == 0);
    auto const pid = ::fork();
    REQUIRE(pid >= 0);
    if (pid == 0)
    {
        auto installed = true;
        if (profile == FilterProfile::worker)
        {
            installed = merovingian::platform::apply_worker_seccomp_filter_with_default(SECCOMP_RET_KILL_PROCESS);
        }
        else if (profile == FilterProfile::decoder)
        {
            installed = merovingian::platform::apply_decoder_seccomp_filter_with_default(SECCOMP_RET_KILL_PROCESS);
        }
        if (!installed)
        {
            ::syscall(__NR_exit_group, 20);
            __builtin_unreachable();
        }
        std::ignore = call(pipe_ends[0]);
        ::syscall(__NR_exit_group, 0);
        __builtin_unreachable();
    }
    ::close(pipe_ends[0]);
    ::close(pipe_ends[1]);
    auto status = int{};
    REQUIRE(::waitpid(pid, &status, 0) == pid);
    if (WIFSIGNALED(status))
    {
        REQUIRE(WTERMSIG(status) == SIGSYS);
        return false;
    }
    REQUIRE(WIFEXITED(status));
    REQUIRE(WEXITSTATUS(status) == 0);
    return true;
}

[[nodiscard]] auto fcntl_call(int fd, int command, long argument) -> long
{
    return ::syscall(__NR_fcntl, fd, command, argument);
}

[[nodiscard]] auto ioctl_call(int fd, unsigned long request) -> long
{
    auto value = int{0};
    return ::syscall(__NR_ioctl, fd, request, &value);
}
} // namespace

SCENARIO("The decoder and worker seccomp filters refuse every command that arranges signal delivery",
         "[platform][seccomp][linux][signal_commands]")
{
    GIVEN("a forked child on a pipe that installs a real filter before the call")
    {
        // Every way a descriptor can be given a signal owner or O_ASYNC (ADR-0642). The owner named is this test
        // process, so a command the filter let through could signal the parent, the case the filter exists to stop.
        auto const self = static_cast<long>(::getpid());
        auto const unsafe_calls = std::array<std::pair<char const*, long (*)(int, long)>, 8>{
            {
             {"F_SETOWN",
                 [](int fd, long pid) {
                     return fcntl_call(fd, F_SETOWN, pid);
                 }},
             {"F_SETOWN_EX",
                 [](int fd, long) {
                     return fcntl_call(fd, F_SETOWN_EX, 0);
                 }},
             {"F_SETSIG",
                 [](int fd, long) {
                     return fcntl_call(fd, F_SETSIG, SIGUSR1);
                 }},
             {"F_SETFL O_ASYNC",
                 [](int fd, long) {
                     return fcntl_call(fd, F_SETFL, O_ASYNC);
                 }},
             {"F_SETFL O_ASYNC|O_NONBLOCK",
                 [](int fd, long) {
                     return fcntl_call(fd, F_SETFL, O_ASYNC | O_NONBLOCK);
                 }},
             {"FIOASYNC",
                 [](int fd, long) {
                     return ioctl_call(fd, FIOASYNC);
                 }},
             {"FIOSETOWN",
                 [](int fd, long) {
                     return ioctl_call(fd, FIOSETOWN);
                 }},
             {"SIOCSPGRP",
                 [](int fd, long) {
                     return ioctl_call(fd, SIOCSPGRP);
                 }},
             }
        };

        WHEN("no filter is installed")
        {
            THEN("the control child survives each call, so the arguments are not what kills it")
            {
                for (auto const& [name, call] : unsafe_calls)
                {
                    CAPTURE(name);
                    REQUIRE(child_survives(FilterProfile::none, [&](int fd) {
                        return call(fd, self);
                    }));
                }
                // TIOCSPGRP, the terminal form, fails on a pipe but must still reach the kernel unfiltered.
                REQUIRE(child_survives(FilterProfile::none, [](int fd) {
                    return ioctl_call(fd, TIOCSPGRP);
                }));
            }
        }

        WHEN("the decoder filter is installed")
        {
            skip_decoder_children_under_tsan();

            THEN("each signalling command is killed by seccomp")
            {
                for (auto const& [name, call] : unsafe_calls)
                {
                    CAPTURE(name);
                    REQUIRE_FALSE(child_survives(FilterProfile::decoder, [&](int fd) {
                        return call(fd, self);
                    }));
                }
                REQUIRE_FALSE(child_survives(FilterProfile::decoder, [](int fd) {
                    return ioctl_call(fd, TIOCSPGRP);
                }));
            }

            THEN("the commands a decoder uses are still allowed")
            {
                // The decoder's allowlist: descriptor and status flags, and the stdio terminal probe and pipe count.
                REQUIRE(child_survives(FilterProfile::decoder, [](int fd) {
                    return fcntl_call(fd, F_GETFD, 0);
                }));
                REQUIRE(child_survives(FilterProfile::decoder, [](int fd) {
                    return fcntl_call(fd, F_SETFD, FD_CLOEXEC);
                }));
                REQUIRE(child_survives(FilterProfile::decoder, [](int fd) {
                    return fcntl_call(fd, F_GETFL, 0);
                }));
                REQUIRE(child_survives(FilterProfile::decoder, [](int fd) {
                    return fcntl_call(fd, F_SETFL, O_NONBLOCK);
                }));
                REQUIRE(child_survives(FilterProfile::decoder, [](int fd) {
                    return ioctl_call(fd, FIONREAD);
                }));
                REQUIRE(child_survives(FilterProfile::decoder, [](int fd) {
                    return ioctl_call(fd, TCGETS);
                }));
            }

            THEN("a command outside the decoder allowlist is killed even though it signals nothing")
            {
                // The decoder profile is an allowlist, so harmless commands it does not name are killed too.
                REQUIRE_FALSE(child_survives(FilterProfile::decoder, [](int fd) {
                    return fcntl_call(fd, F_SETPIPE_SZ, 65536);
                }));
                REQUIRE_FALSE(child_survives(FilterProfile::decoder, [](int fd) {
                    return ioctl_call(fd, FIONBIO);
                }));
            }
        }

        WHEN("the federation worker filter is installed")
        {
            THEN("each signalling command is killed by seccomp")
            {
                for (auto const& [name, call] : unsafe_calls)
                {
                    CAPTURE(name);
                    REQUIRE_FALSE(child_survives(FilterProfile::worker, [&](int fd) {
                        return call(fd, self);
                    }));
                }
                REQUIRE_FALSE(child_survives(FilterProfile::worker, [](int fd) {
                    return ioctl_call(fd, TIOCSPGRP);
                }));
            }

            THEN("every other command is still allowed")
            {
                // The worker profile is a denylist: the same two harmless commands the decoder refuses pass here.
                REQUIRE(child_survives(FilterProfile::worker, [](int fd) {
                    return fcntl_call(fd, F_GETFD, 0);
                }));
                REQUIRE(child_survives(FilterProfile::worker, [](int fd) {
                    return fcntl_call(fd, F_SETFL, O_NONBLOCK);
                }));
                REQUIRE(child_survives(FilterProfile::worker, [](int fd) {
                    return fcntl_call(fd, F_SETPIPE_SZ, 65536);
                }));
                REQUIRE(child_survives(FilterProfile::worker, [](int fd) {
                    return ioctl_call(fd, FIONBIO);
                }));
                REQUIRE(child_survives(FilterProfile::worker, [](int fd) {
                    return ioctl_call(fd, FIONREAD);
                }));
            }
        }
    }
}

// Audit run-3, sandbox.worker-seccomp.ioctl-denylist-admits-tiocsti-on-inherited-terminal (ADR-0731). A server started
// from a shell hands its worker the shell's terminal. These run the real filter in a forked child whose controlling
// terminal is a pseudo-terminal it holds open, the one case where the kernel would let TIOCSTI through.
namespace
{
enum class TerminalCallOutcome
{
    survived,
    killed,
    no_terminal,
};

// The exit code of a child that could not make a pseudo-terminal its controlling terminal.
constexpr auto no_terminal_exit = 40;

// Forks a child that opens a pseudo-terminal pair, starts a session and makes the slave its controlling terminal, then
// installs `profile` and makes ioctl(slave, request, &byte), the call TIOCSTI takes. Reports whether seccomp killed it.
[[nodiscard]] auto terminal_ioctl_outcome(FilterProfile profile, unsigned long request) -> TerminalCallOutcome
{
    auto const pid = ::fork();
    REQUIRE(pid >= 0);
    if (pid == 0)
    {
        auto const master = ::posix_openpt(O_RDWR | O_NOCTTY);
        auto slave_name = std::array<char, 128>{};
        if (master < 0 || ::grantpt(master) != 0 || ::unlockpt(master) != 0 ||
            ::ptsname_r(master, slave_name.data(), slave_name.size()) != 0 || ::setsid() < 0)
        {
            ::_exit(no_terminal_exit);
        }
        auto const slave = ::open(slave_name.data(), O_RDWR | O_NOCTTY);
        if (slave < 0 || ::ioctl(slave, TIOCSCTTY, 0) != 0)
        {
            ::_exit(no_terminal_exit);
        }
        auto installed = true;
        if (profile == FilterProfile::worker)
        {
            installed = merovingian::platform::apply_worker_seccomp_filter_with_default(SECCOMP_RET_KILL_PROCESS);
        }
        else if (profile == FilterProfile::decoder)
        {
            installed = merovingian::platform::apply_decoder_seccomp_filter_with_default(SECCOMP_RET_KILL_PROCESS);
        }
        if (!installed)
        {
            ::syscall(__NR_exit_group, 20);
            __builtin_unreachable();
        }
        auto byte = char{'x'};
        std::ignore = ::syscall(__NR_ioctl, slave, request, &byte);
        ::syscall(__NR_exit_group, 0);
        __builtin_unreachable();
    }
    auto status = int{};
    REQUIRE(::waitpid(pid, &status, 0) == pid);
    if (WIFSIGNALED(status))
    {
        REQUIRE(WTERMSIG(status) == SIGSYS);
        return TerminalCallOutcome::killed;
    }
    REQUIRE(WIFEXITED(status));
    if (WEXITSTATUS(status) == no_terminal_exit)
    {
        return TerminalCallOutcome::no_terminal;
    }
    REQUIRE(WEXITSTATUS(status) == 0);
    return TerminalCallOutcome::survived;
}
} // namespace

SCENARIO("The worker and decoder seccomp filters refuse to push input into a terminal",
         "[platform][seccomp][linux][terminal_injection]")
{
    GIVEN("a forked child whose controlling terminal is a pseudo-terminal it holds open")
    {
        if (terminal_ioctl_outcome(FilterProfile::none, TCGETS) == TerminalCallOutcome::no_terminal)
        {
            SKIP("no pseudo-terminal can be opened here");
        }

        WHEN("no filter is installed")
        {
            THEN("TIOCSTI and TIOCLINUX reach the kernel, so a kill below is the filter's doing")
            {
                REQUIRE(terminal_ioctl_outcome(FilterProfile::none, TIOCSTI) == TerminalCallOutcome::survived);
                REQUIRE(terminal_ioctl_outcome(FilterProfile::none, TIOCLINUX) == TerminalCallOutcome::survived);
            }
        }

        WHEN("the federation worker filter is installed")
        {
            THEN("pushing a byte into the terminal's input and the console ioctl are killed")
            {
                REQUIRE(terminal_ioctl_outcome(FilterProfile::worker, TIOCSTI) == TerminalCallOutcome::killed);
                REQUIRE(terminal_ioctl_outcome(FilterProfile::worker, TIOCLINUX) == TerminalCallOutcome::killed);
            }

            THEN("reading the terminal's settings, which stdio probes, is still allowed")
            {
                REQUIRE(terminal_ioctl_outcome(FilterProfile::worker, TCGETS) == TerminalCallOutcome::survived);
            }
        }

        WHEN("the decoder filter is installed")
        {
            skip_decoder_children_under_tsan();

            THEN("both are killed by its allowlist")
            {
                REQUIRE(terminal_ioctl_outcome(FilterProfile::decoder, TIOCSTI) == TerminalCallOutcome::killed);
                REQUIRE(terminal_ioctl_outcome(FilterProfile::decoder, TIOCLINUX) == TerminalCallOutcome::killed);
                REQUIRE(terminal_ioctl_outcome(FilterProfile::decoder, TCGETS) == TerminalCallOutcome::survived);
            }
        }
    }
}

SCENARIO("The decoder seccomp filter can stat only a descriptor", "[platform][seccomp][linux][decoder_stat]")
{
    GIVEN("a forked child on a pipe that installs the decoder filter before the call")
    {
        skip_decoder_children_under_tsan();

        WHEN("it asks for the status of a path")
        {
            THEN("newfstatat and statx are killed by seccomp, and an AT_EMPTY_PATH form is no exception")
            {
                struct stat metadata{};
                REQUIRE(child_survives(FilterProfile::none, [&](int) {
                    return ::syscall(__NR_newfstatat, AT_FDCWD, "/", &metadata, 0);
                }));
                REQUIRE_FALSE(child_survives(FilterProfile::decoder, [&](int) {
                    return ::syscall(__NR_newfstatat, AT_FDCWD, "/", &metadata, 0);
                }));
                REQUIRE_FALSE(child_survives(FilterProfile::decoder, [&](int fd) {
                    return ::syscall(__NR_newfstatat, fd, "/", &metadata, AT_EMPTY_PATH);
                }));
                REQUIRE(child_survives(FilterProfile::none, [](int) {
                    struct statx extended{};
                    return ::syscall(__NR_statx, AT_FDCWD, "/", 0, STATX_BASIC_STATS, &extended);
                }));
                REQUIRE_FALSE(child_survives(FilterProfile::decoder, [](int) {
                    struct statx extended{};
                    return ::syscall(__NR_statx, AT_FDCWD, "/", 0, STATX_BASIC_STATS, &extended);
                }));
            }
        }

        WHEN("it asks for the status of a descriptor it holds")
        {
            THEN("fstat is allowed")
            {
                struct stat metadata{};
                REQUIRE(child_survives(FilterProfile::decoder, [&](int fd) {
                    return ::syscall(__NR_fstat, fd, &metadata);
                }));
            }
        }
    }
}
#endif // __linux__
