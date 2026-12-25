// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

// Integration test: spawn the real merovingian-server binary, let it run under
// full platform hardening (seccomp, capability drop, no-new-privs) for 10 s,
// then verify it shuts down cleanly via SIGTERM.
//
// This test catches seccomp filter gaps that are invisible to in-process unit
// tests — specifically syscalls made by glibc thread initialisation AFTER the
// filter is installed (rseq, membarrier, getcpu, futex_waitv). A filter gap
// produces SIGSYS (SECCOMP_RET_KILL_PROCESS) and the server dies with "Bad
// system call" immediately after the listeners become active.
//
// Because the project now refuses to start unless every hardening control is
// `enabled`, the test is skipped when the current build or runtime environment
// cannot satisfy that requirement. The skip is detected from the server log
// rather than by duplicating the readiness logic in the test runner, and it is
// a recorded SKIP, so tests/expected_skips.json must name each CI job that may
// take it (ADR-0546). It skips only when every control the refusal names is one
// a runner or build may lack. A refusal over a control the server applies to
// itself fails, and so does a hardening plan decision that is not accepted with
// no reason, such as one left off for a test executable (CASA 6.2.1, ADR-0884,
// ADR-0951).
//
// It also proves the listener actually serves: once "Listeners active" is
// logged, it issues a real HTTP GET over a real TCP socket against the
// spawned process's client listener and requires a genuine 200 response,
// before requesting graceful shutdown via SIGTERM. This is deliberately not
// an in-process test of the listener object (see
// tests/integration/test_http_server_listener_flow.cpp for that) — it is the
// only test in the suite that proves the actual `merovingian-server` binary,
// spawned the way a service manager spawns it, answers real client traffic
// and stops cleanly on the shutdown signal.

#include "../support/MasterKey.hpp"
#include "../support/TempDirectory.hpp"
#include "BoundedConnect.hpp"
#include "merovingian/core/FileDescriptor.hpp"

#include <arpa/inet.h>
#include <catch2/catch_test_macros.hpp>
#include <fcntl.h>
#include <netinet/in.h>
#include <spawn.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <optional>
#include <random>
#include <signal.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#ifndef MEROVINGIAN_TEST_SERVER_BINARY
#define MEROVINGIAN_TEST_SERVER_BINARY ""
#endif
#ifndef MEROVINGIAN_TEST_FEDERATION_WORKER
#define MEROVINGIAN_TEST_FEDERATION_WORKER ""
#endif

// environ is a POSIX global; declare it for posix_spawn envp building.
extern char** environ; // NOLINT(cppcoreguidelines-avoid-non-const-global-variables)

namespace
{

[[nodiscard]] auto server_binary() -> std::string_view
{
    return MEROVINGIAN_TEST_SERVER_BINARY;
}

[[nodiscard]] auto federation_worker_binary() -> std::string_view
{
    return MEROVINGIAN_TEST_FEDERATION_WORKER;
}

// RAII temp directory removed on destruction.
struct TempDir final
{
    std::filesystem::path path;

    explicit TempDir()
    {
        auto rng = std::mt19937{std::random_device{}()};
        auto dist = std::uniform_int_distribution<std::uint64_t>{};
        auto const base = merovingian::tests::temporary_directory();
        while (true)
        {
            auto candidate = base / ("merv-startup-" + std::to_string(dist(rng)));
            if (!std::filesystem::exists(candidate))
            {
                std::filesystem::create_directories(candidate);
                path = std::move(candidate);
                return;
            }
        }
    }

    ~TempDir() noexcept
    {
        try
        {
            std::filesystem::remove_all(path);
        }
        catch (...)
        {
        }
    }

    TempDir(TempDir const&) = delete;
    auto operator=(TempDir const&) -> TempDir& = delete;
    TempDir(TempDir&&) = delete;
    auto operator=(TempDir&&) -> TempDir& = delete;
};

// Bind to loopback:0 to let the kernel assign a free port, then close the
// socket. There is a small TOCTOU window, which is acceptable for test use only
// because the scenario carries [serial]: it keeps the other tests of the same Meson
// run from running beside it. That narrows the race; it cannot reserve the port, so
// a process outside the run could still take it.
[[nodiscard]] auto probe_free_port() -> std::uint16_t
{
    auto const fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
    {
        return 0;
    }
    auto const reuse = int{1};
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
    auto addr = sockaddr_in{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0)
    {
        ::close(fd);
        return 0;
    }
    auto len = socklen_t{sizeof(addr)};
    ::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len);
    ::close(fd);
    return ntohs(addr.sin_port);
}

// Three probed ports that all differ, or a zero where a probe failed or no distinct port came in a bounded number of
// draws.
[[nodiscard]] auto probe_distinct_free_ports() -> std::array<std::uint16_t, 3>
{
    constexpr auto max_draws = 32;
    auto ports = std::array<std::uint16_t, 3>{};
    for (auto index = std::size_t{0U}; index < ports.size(); ++index)
    {
        for (auto draw = 0; draw < max_draws && ports[index] == 0; ++draw)
        {
            auto const port = probe_free_port();
            if (port == 0)
            {
                break;
            }
            auto const taken = std::next(ports.begin(), static_cast<std::ptrdiff_t>(index));
            if (std::find(ports.begin(), taken, port) == taken)
            {
                ports[index] = port;
            }
        }
    }
    return ports;
}

// Write a minimal no-TLS SQLite config that the server can start with.
// SQLite auto-migrates on first open so no separate db-migrate step is needed.
// A master key file is generated so the federation worker IPC channel can be
// mutually authenticated (issue #318); the worker fails closed without it.
auto write_minimal_config(std::filesystem::path const& config_path, std::filesystem::path const& db_path,
                          std::string_view worker_binary, std::uint16_t client_port, std::uint16_t fed_port,
                          std::uint16_t admin_port) -> void
{
    auto const master_key_path = merovingian::tests::master_key_file();
    {
        auto f = std::ofstream{config_path};
        f << "server.name=localhost.test\n"
          << "server.public_baseurl=https://localhost.test\n"
          << "listeners.client.bind=127.0.0.1:" << client_port << "\n"
          << "listeners.client.tls=false\n"
          << "listeners.federation.bind=127.0.0.1:" << fed_port << "\n"
          << "listeners.federation.tls=false\n"
          // The admin listener is on by default at 127.0.0.1:8010; a free port keeps this test from failing when
          // anything else on the machine holds 8010 (ADR-0887).
          << "listeners.admin.bind=127.0.0.1:" << admin_port << "\n"
          << "database.backend=sqlite\n"
          << "database.sqlite_path=" << db_path.string() << "\n"
          << "security.secrets.master_key_file=" << master_key_path << "\n"
          << "federation.worker.binary=" << worker_binary
          << "\n"
          // ADR-0062 part 3: this test spawns a real merovingian-server,
          // which spawns a real worker with federation.worker.apply_hardening
          // defaulting true. Landlock is applied unconditionally at worker
          // startup independent of that flag, so without this opt-out the
          // worker would refuse to start on any test/CI kernel older than
          // Linux 5.13 or with Landlock disabled at boot, turning this
          // hardening test into a federation-worker-availability test it was
          // never meant to be. On a kernel that does have Landlock, it is
          // still applied for real -- this opt-out only changes behaviour
          // when Landlock is genuinely unavailable.
          << "federation.worker.allow_without_landlock=true\n";
#if !defined(__linux__)
        // ADR-0041: the worker's in-process sandbox exists only on Linux, so
        // elsewhere the worker refuses to start until the config accepts that,
        // as scripts/check-startup-hardening-gate.sh does for the packaged
        // server. The main process still applies its own platform hardening
        // (Capsicum or pledge), which is what this test exercises there.
        f << "federation.worker.apply_hardening=false\n";
#endif
    }
    // The server rejects config files with group/other write permission.
    ::chmod(config_path.c_str(), 0644); // NOLINT(google-runtime-int)
}

// The old test-only opt-out. The server once skipped its runtime hardening
// plan when this was set (CASA 6.2.1, gap G6); it must now ignore it (ADR-0884).
constexpr auto old_hardening_opt_out = std::string_view{"MEROVINGIAN_TEST_DISABLE_HARDENING"};

// The diagnostic start_runtime() logs when it leaves the hardening plan off.
constexpr auto hardening_left_off_event = std::string_view{"hardening.test_disable"};

// Both start-up refusals from main.cpp begin with this: the early check
// ("... reports a disabled control: <name> (<note>)") and the final check
// ("... reports a non-enabled control", after one line per control).
constexpr auto startup_refused = std::string_view{"Startup refused: hardening self-check"};
constexpr auto early_refusal = std::string_view{"Startup refused: hardening self-check reports a disabled control: "};

// start_runtime() logs its hardening plan decision with this event, as
// "accepted=<bool> reason=<text>". A plan applied in full is accepted with no
// reason. The reason it gives when the plan is left off for a test executable
// must never appear in the shipped binary's log, whether or not the diagnostic
// above is logged too; nor may any other reason, which would mean the plan was
// left off or applied only in part. The federation worker hardens itself and
// gives its own fixed reason, should its log reach the same pipe.
constexpr auto hardening_decision_event = std::string_view{"event=start.hardening_controls"};
constexpr auto plan_left_off_reason = std::string_view{"left off by the test executable"};
constexpr auto worker_decision_reason = std::string_view{"applied by the caller before start_runtime"};

// One line per control, from log_hardening_summary() in main.cpp.
constexpr auto self_check_line = std::string_view{"Hardening self-check: "};

[[nodiscard]] auto lines_containing(std::string_view log, std::string_view needle) -> std::vector<std::string>
{
    auto lines = std::vector<std::string>{};
    while (!log.empty())
    {
        auto const end = log.find('\n');
        auto const line = log.substr(0, end);
        if (line.find(needle) != std::string_view::npos)
        {
            lines.emplace_back(line);
        }
        log = end == std::string_view::npos ? std::string_view{} : log.substr(end + 1U);
    }
    return lines;
}

// The names of the controls the server's self-check reported as not enabled.
[[nodiscard]] auto controls_not_enabled(std::string_view log) -> std::vector<std::string>
{
    auto names = std::vector<std::string>{};
    for (auto const& line : lines_containing(log, early_refusal))
    {
        auto const rest = std::string_view{line}.substr(line.find(early_refusal) + early_refusal.size());
        names.emplace_back(rest.substr(0, rest.find(" (")));
    }
    for (auto const& line : lines_containing(log, self_check_line))
    {
        auto const rest = std::string_view{line}.substr(line.find(self_check_line) + self_check_line.size());
        auto const equals = rest.find('=');
        if (equals == std::string_view::npos)
        {
            continue;
        }
        auto const status = rest.substr(equals + 1U, rest.find(' ', equals) - (equals + 1U));
        if (status != "enabled")
        {
            names.emplace_back(rest.substr(0, equals));
        }
    }
    return names;
}

// The controls a CI runner or a build may lack without a defect in the server:
// a debug build has no _FORTIFY_SOURCE (and so no compiler hardening), a
// sanitizer or coverage build can change the ELF properties, and a process
// without CAP_SETPCAP cannot drop the capability bounding set. NetBSD has no
// seccomp (ADR-0378). A control the server applies to itself (seccomp,
// no_new_privs, the core dump policy, pledge/unveil, Capsicum) is not here, so a
// refusal over one of those fails. Nor are the privilege-drop and filesystem
// checks: only root fails them, and the scenario skips for root before it
// starts the server. This list alone does not catch a plan that start_runtime()
// leaves off: on Linux run_server has already applied the whole plan by then, so
// no self-check result changes. require_hardening_plan_applied() reads the
// decision start_runtime() logs for that.
[[nodiscard]] auto control_may_be_missing_on_this_runner(std::string_view name) -> bool
{
    static constexpr auto runner_or_build_controls = std::array<std::string_view, 7>{
        "compiler hardening", "linker hardening",    "PIE", "RELRO", "stack protector",
        "FORTIFY_SOURCE",     "capability bounding",
    };
#if defined(__NetBSD__)
    if (name == "seccomp")
    {
        return true;
    }
#endif
    return std::ranges::find(runner_or_build_controls, name) != runner_or_build_controls.end();
}

// Fails unless every hardening decision start_runtime() logged applied the plan.
// The decision is logged before the listeners are bound, so it must be present
// unless the early self-check refused start-up before start_runtime() ran.
auto require_hardening_plan_applied(std::string const& log) -> void
{
    INFO("server log:\n" << log);
    REQUIRE(log.find(hardening_left_off_event) == std::string::npos);
    auto const decisions = lines_containing(log, hardening_decision_event);
    if (log.find(early_refusal) == std::string::npos)
    {
        REQUIRE_FALSE(decisions.empty());
    }
    auto main_process_applied_the_plan = decisions.empty();
    for (auto const& decision : decisions)
    {
        INFO(decision);
        CHECK(decision.find(plan_left_off_reason) == std::string::npos);
        CHECK(decision.find(" accepted=true ") != std::string::npos);
        auto const reason_at = decision.find(" reason=");
        REQUIRE(reason_at != std::string::npos);
        auto reason = std::string_view{decision}.substr(reason_at + std::string_view{" reason="}.size());
        if (reason.ends_with('\r'))
        {
            reason.remove_suffix(1U);
        }
        CHECK((reason.empty() || reason == worker_decision_reason));
        main_process_applied_the_plan = main_process_applied_the_plan || reason.empty();
    }
    CHECK(main_process_applied_the_plan);
}

// Build a child environment from this process's, with the old opt-out set to 1,
// so the scenario proves the shipped binary applies full platform hardening
// even when its environment asks it not to.
[[nodiscard]] auto build_child_env() -> std::vector<std::string>
{
    auto result = std::vector<std::string>{};
    for (auto** p = environ; *p != nullptr; ++p)
    {
        auto const entry = std::string_view{*p};
        if (entry.starts_with(old_hardening_opt_out) && entry.substr(old_hardening_opt_out.size()).starts_with('='))
        {
            continue;
        }
        result.emplace_back(entry);
    }
    result.emplace_back(std::string{old_hardening_opt_out} + "=1");
    return result;
}

// RAII guard that kills and reaps the child process on destruction.
struct ServerGuard final
{
    pid_t pid{-1};
    int log_pipe_read{-1};
    int exit_status{-1};
    bool reaped{false};

    ServerGuard() = default;

    ~ServerGuard() noexcept
    {
        if (log_pipe_read >= 0)
        {
            ::close(log_pipe_read);
            log_pipe_read = -1;
        }
        if (pid > 0)
        {
            ::kill(pid, SIGKILL);
            ::waitpid(pid, nullptr, 0);
            pid = -1;
        }
    }

    ServerGuard(ServerGuard const&) = delete;
    auto operator=(ServerGuard const&) -> ServerGuard& = delete;
    ServerGuard(ServerGuard&&) = delete;
    auto operator=(ServerGuard&&) -> ServerGuard& = delete;

    // True if the child is still running. Uses waitpid(WNOHANG) so that a
    // process which has already exited (and would otherwise exist only as a
    // zombie) is reported as not alive. When the child has exited, its status
    // is stored and the pid is cleared to prevent the destructor from sending
    // SIGKILL to a stale pid.
    [[nodiscard]] auto alive() noexcept -> bool
    {
        if (pid <= 0)
        {
            return false;
        }

        auto const rc = ::waitpid(pid, &exit_status, WNOHANG);
        if (rc > 0)
        {
            reaped = true;
            pid = -1;
            return false;
        }
        if (rc == 0)
        {
            return true;
        }

        // rc < 0: unexpected error — treat the process as gone.
        pid = -1;
        return false;
    }
};

// Launch the server, redirecting stdout and stderr to a pipe so we can detect
// the "Listeners active" log line. The child's environment sets
// MEROVINGIAN_TEST_DISABLE_HARDENING=1, which it must ignore.
[[nodiscard]] auto launch_server(std::string const& binary, std::filesystem::path const& config_path,
                                 std::vector<std::string> const& child_env, ServerGuard& out) -> bool
{
    auto pipe_fds = std::array<int, 2>{-1, -1};
    if (::pipe(pipe_fds.data()) != 0)
    {
        return false;
    }
    // Read end: non-blocking so wait_for_log_line can use select() correctly.
    ::fcntl(pipe_fds[0], F_SETFL, ::fcntl(pipe_fds[0], F_GETFL) | O_NONBLOCK);
    // Read end: close-on-exec so the child does not inherit it.
    ::fcntl(pipe_fds[0], F_SETFD, FD_CLOEXEC);
    // Write end has no CLOEXEC; child inherits it and we dup2 it to std{out,err}.

    auto actions = posix_spawn_file_actions_t{};
    ::posix_spawn_file_actions_init(&actions);
    ::posix_spawn_file_actions_adddup2(&actions, pipe_fds[1], STDOUT_FILENO);
    ::posix_spawn_file_actions_adddup2(&actions, pipe_fds[1], STDERR_FILENO);
    // Close the original write-end fd in the child after dup2.
    ::posix_spawn_file_actions_addclose(&actions, pipe_fds[1]);

    auto config_str = config_path.string();
    // argv must be char* (not const char*) per POSIX — cast is safe: spawn
    // treats argv as read-only.
    char* argv[] = {const_cast<char*>(binary.c_str()), const_cast<char*>("--config"),
                    const_cast<char*>(config_str.c_str()), nullptr};

    auto env_ptrs = std::vector<char*>{};
    env_ptrs.reserve(child_env.size() + 1U);
    for (auto const& s : child_env)
    {
        env_ptrs.push_back(const_cast<char*>(s.c_str()));
    }
    env_ptrs.push_back(nullptr);

    auto child_pid = pid_t{};
    auto const rc = ::posix_spawn(&child_pid, binary.c_str(), &actions, nullptr, argv, env_ptrs.data());
    ::posix_spawn_file_actions_destroy(&actions);
    ::close(pipe_fds[1]); // parent closes write end; read end stays open

    if (rc != 0)
    {
        ::close(pipe_fds[0]);
        return false;
    }

    out.log_pipe_read = pipe_fds[0];
    out.pid = child_pid;
    return true;
}

// Read from read_fd until target is found in the accumulated output or timeout
// expires. Uses select() to avoid busy-waiting. Returns true when target is found.
// All data read from the pipe is appended to out_accumulated so callers can
// inspect log lines that arrived in the same read() as the target.
[[nodiscard]] auto wait_for_log_line(int read_fd, std::string_view target, std::chrono::seconds timeout,
                                     std::string& out_accumulated) -> bool
{
    auto const deadline = std::chrono::steady_clock::now() + timeout;
    auto chunk = std::array<char, 4096>{};

    while (std::chrono::steady_clock::now() < deadline)
    {
        auto const remaining_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
        if (remaining_ms <= 0)
        {
            break;
        }

        // Cap the select() wait at 1 s so we don't overshoot the deadline too badly.
        auto tv = timeval{};
        tv.tv_sec = static_cast<long>(std::min<long long>(remaining_ms / 1000LL, 1LL));
        // suseconds_t is `int` on NetBSD; cast directly to the target type so the
        // assignment does not narrow a 64-bit long ([-Wshorten-64-to-32] error).
        // The value (0..999000) always fits in int.
        tv.tv_usec = static_cast<suseconds_t>((remaining_ms % 1000LL) * 1000LL);

        auto rfds = fd_set{};
        FD_ZERO(&rfds);
        FD_SET(read_fd, &rfds);

        if (::select(read_fd + 1, &rfds, nullptr, nullptr, &tv) <= 0)
        {
            continue; // timeout slice or EINTR — loop and check deadline
        }

        auto const n = ::read(read_fd, chunk.data(), chunk.size() - 1U);
        if (n <= 0)
        {
            return false; // EOF: process exited before printing the target line
        }
        out_accumulated.append(chunk.data(), static_cast<std::size_t>(n));
        if (out_accumulated.find(target) != std::string::npos)
        {
            return true;
        }
    }
    return false;
}

// Poll for the child to exit, with a deadline. Returns true when the child has
// exited; fills out_status with the raw waitpid() status on success.
[[nodiscard]] auto wait_for_exit(pid_t pid, std::chrono::seconds timeout, int& out_status) -> bool
{
    auto const deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline)
    {
        auto const rc = ::waitpid(pid, &out_status, WNOHANG);
        if (rc > 0)
        {
            return true;
        }
        if (rc < 0)
        {
            return false; // unexpected error
        }
        std::this_thread::sleep_for(std::chrono::milliseconds{100});
    }
    return false;
}

// Read everything currently available from read_fd. Non-blocking; returns what
// has already been emitted by the child process.
[[nodiscard]] auto drain_pipe(int read_fd) -> std::string
{
    auto result = std::string{};
    auto chunk = std::array<char, 4096>{};
    while (true)
    {
        auto const n = ::read(read_fd, chunk.data(), chunk.size() - 1U);
        if (n <= 0)
        {
            break;
        }
        result.append(chunk.data(), static_cast<std::size_t>(n));
    }
    return result;
}

// The server refused start-up. Waits for it to exit and reads the rest of its
// log, then skips, so that tests/expected_skips.json must name the job, only
// when every control the refusal names is one the runner or build may lack.
// Any other refusal fails: it never passes without a recorded skip.
auto skip_or_fail_refused_start_up(ServerGuard& guard, std::string& log) -> void
{
    if (guard.pid > 0)
    {
        auto exit_status = int{};
        if (wait_for_exit(guard.pid, std::chrono::seconds{10}, exit_status))
        {
            guard.pid = -1;
        }
    }
    log += drain_pipe(guard.log_pipe_read);
    require_hardening_plan_applied(log);

    auto const missing = controls_not_enabled(log);
    if (missing.empty())
    {
        FAIL("the server refused start-up without naming a control that is not enabled:\n" + log);
    }
    auto names = std::string{};
    for (auto const& name : missing)
    {
        if (!control_may_be_missing_on_this_runner(name))
        {
            FAIL("the server refused start-up because '" + name +
                 "' is not enabled, a control it applies to itself, so it did not apply its own hardening:\n" + log);
        }
        names += names.empty() ? name : ", " + name;
    }
    SKIP("this build or runner cannot satisfy every hardening control: " + names);
}

// Connects to 127.0.0.1:port, sends a minimal HTTP/1.1 GET request for `path`,
// and returns the parsed status code from the response's status line, or
// std::nullopt if the connection could not be established, the request could
// not be sent, or no response arrived before `timeout`. This is a raw POSIX
// socket client rather than the project's OutboundClient deliberately: the
// point of this helper is to prove the *real, spawned merovingian-server
// process* answers ordinary TCP connections the way any Matrix client would,
// independent of anything else in this codebase.
[[nodiscard]] auto http_get_status(std::string_view host, std::uint16_t port, std::string_view path,
                                   std::chrono::seconds timeout) -> std::optional<int>
{
    auto const fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
    {
        return std::nullopt;
    }
    auto guard = merovingian::core::FileDescriptor{fd};

    auto addr = sockaddr_in{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (::inet_pton(AF_INET, std::string{host}.c_str(), &addr.sin_addr) != 1)
    {
        return std::nullopt;
    }
    if (!merovingian::tests::connect_within(guard.get(), *reinterpret_cast<sockaddr*>(&addr), sizeof(addr)))
    {
        return std::nullopt;
    }

    auto const request = "GET " + std::string{path} +
                         " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\nUser-Agent: "
                         "merovingian-startup-flow-test\r\n\r\n";
    if (::send(guard.get(), request.data(), request.size(), 0) < 0)
    {
        return std::nullopt;
    }

    auto response = std::string{};
    auto chunk = std::array<char, 4096>{};
    auto const deadline = std::chrono::steady_clock::now() + timeout;
    while (response.find("\r\n") == std::string::npos && std::chrono::steady_clock::now() < deadline)
    {
        auto const remaining_ms =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
        if (remaining_ms <= 0)
        {
            break;
        }
        auto tv = timeval{};
        tv.tv_sec = static_cast<long>(std::min<long long>(remaining_ms / 1000LL, 1LL));
        tv.tv_usec = static_cast<suseconds_t>((remaining_ms % 1000LL) * 1000LL);
        auto rfds = fd_set{};
        FD_ZERO(&rfds);
        FD_SET(guard.get(), &rfds);
        if (::select(guard.get() + 1, &rfds, nullptr, nullptr, &tv) <= 0)
        {
            continue;
        }
        auto const n = ::recv(guard.get(), chunk.data(), chunk.size(), 0);
        if (n <= 0)
        {
            break;
        }
        response.append(chunk.data(), static_cast<std::size_t>(n));
    }

    // Status line: "HTTP/1.1 200 OK\r\n..."
    if (response.rfind("HTTP/1.", 0) != 0)
    {
        return std::nullopt;
    }
    auto const space = response.find(' ');
    if (space == std::string::npos)
    {
        return std::nullopt;
    }
    try
    {
        return std::stoi(response.substr(space + 1U, 3U));
    }
    catch (std::exception const&)
    {
        return std::nullopt;
    }
}

} // namespace

SCENARIO("merovingian-server either starts under full platform hardening or refuses to start when hardening cannot be "
         "enabled, whatever MEROVINGIAN_TEST_DISABLE_HARDENING says",
         "[platform][hardening][integration][startup][binary][serial]")
{
    GIVEN("the server binary and federation worker binary are available")
    {
#if defined(__SANITIZE_THREAD__) || (defined(__has_feature) && __has_feature(thread_sanitizer))
        // ThreadSanitizer's runtime issues syscalls the seccomp allowlist does not
        // permit (beyond personality), so the TSan-instrumented server is killed
        // via SIGSYS before reaching the listening state. No sanitizer job covers
        // that state: the asan-ubsan server refuses start-up at its final
        // self-check. ubuntu-hardened-listener-coverage does.
        SKIP("binary startup hardening test skipped under ThreadSanitizer");
#endif

        // tests/meson.build always passes both paths; an empty one is a broken build.
        REQUIRE_FALSE(server_binary().empty());
        REQUIRE_FALSE(federation_worker_binary().empty());

        // The server refuses to start when run as root: the privilege-drop and
        // filesystem-restriction hardening checks report `disabled` and the early
        // startup self-check aborts before binding listeners. CI distro containers
        // (debian/fedora/rhel/opensuse) and BSD VMs run as root, so the binary
        // startup test can never reach the listening state there. Skip rather than
        // fail -- the refusal is the designed, correct behaviour -- and the skip is
        // recorded, so only the jobs tests/expected_skips.json names may take it.
        if (::geteuid() == 0)
        {
            SKIP("binary startup hardening test skipped: the server refuses to run as root by design "
                 "(privilege-drop hardening check). Re-run as a non-root user to exercise the "
                 "seccomp startup path.");
        }

        auto const tmp = TempDir{};
        auto const db_path = tmp.path / "test.db";
        auto const config_path = tmp.path / "test.conf";

        // Each probe closes its socket, so a later probe can return a port an earlier one gave: draw until all
        // three differ, as the config refuses two listeners on one address.
        auto const [client_port, fed_port, admin_port] = probe_distinct_free_ports();
        REQUIRE(client_port != 0);
        REQUIRE(fed_port != 0);
        REQUIRE(admin_port != 0);
        REQUIRE(client_port != fed_port);
        REQUIRE(client_port != admin_port);
        REQUIRE(fed_port != admin_port);

        write_minimal_config(config_path, db_path, federation_worker_binary(), client_port, fed_port, admin_port);

        // Set the old opt-out in the child environment: the server must still
        // apply full seccomp + capability drop + no-new-privs (ADR-0884).
        auto const child_env = build_child_env();

        WHEN("the server binary is started with a minimal SQLite config and MEROVINGIAN_TEST_DISABLE_HARDENING=1")
        {
            auto guard = ServerGuard{};
            auto const binary = std::string{server_binary()};
            REQUIRE(launch_server(binary, config_path, child_env, guard));

            // "Listeners active; awaiting traffic..." is the INFO log line emitted
            // once all TCP sockets are bound and the seccomp filter, capability drop,
            // and no-new-privs are fully applied. Capture every byte read so that
            // log lines arriving in the same read() as the target are preserved.
            auto startup_log = std::string{};
            auto const ready =
                wait_for_log_line(guard.log_pipe_read, "Listeners active", std::chrono::seconds{20}, startup_log);

            THEN("the server keeps its runtime hardening plan on and reaches the listening state without crashing")
            {
                // The server performs the final hardening self-check right after
                // logging "Listeners active". Read its log until it refuses
                // start-up, dies, or has kept running for 5 s past that line.
                auto server_log = startup_log;
                for (auto i = 0; ready && i < 50 && server_log.find(startup_refused) == std::string::npos; ++i)
                {
                    if (!guard.alive())
                    {
                        break;
                    }
                    std::this_thread::sleep_for(std::chrono::milliseconds{100});
                    server_log += drain_pipe(guard.log_pipe_read);
                }

                // A refusal skips only when the runner or build lacks a control
                // (and the plan was applied); any other refusal fails.
                if (server_log.find(startup_refused) != std::string::npos)
                {
                    skip_or_fail_refused_start_up(guard, server_log);
                }

                // Checked before anything else can fail: a server that honoured
                // the variable left its hardening plan off in start_runtime().
                require_hardening_plan_applied(server_log);
                INFO("server log:\n" << server_log);
                REQUIRE(ready);

                if (!guard.alive())
                {
                    server_log += drain_pipe(guard.log_pipe_read);
                    if (server_log.find(startup_refused) != std::string::npos)
                    {
                        skip_or_fail_refused_start_up(guard, server_log);
                    }
                    FAIL("server died before the 10 s idle window; likely seccomp gap or crash:\n" + server_log);
                }

                // Confirm it survives 10 s of idle operation under full hardening.
                // A seccomp gap (SIGSYS / SECCOMP_RET_KILL_PROCESS) would kill the
                // process during this window, causing alive() to return false.
                std::this_thread::sleep_for(std::chrono::seconds{10});
                if (!guard.alive())
                {
                    auto const drain = drain_pipe(guard.log_pipe_read);
                    FAIL("server died during 10 s idle window under full hardening; likely seccomp gap:\n" + drain);
                }

                AND_THEN("the real spawned process answers an actual HTTP request on its client listener")
                {
                    // This is the crux of "real listener coverage": prove the
                    // process the service manager would run actually serves a
                    // client, not merely that it logged "Listeners active" and
                    // stayed alive. GET /_matrix/client/versions requires no
                    // auth and no database fixture, so it is a minimal, stable
                    // probe of end-to-end request handling.
                    auto const status =
                        http_get_status("127.0.0.1", client_port, "/_matrix/client/versions", std::chrono::seconds{10});
                    if (!guard.alive())
                    {
                        auto const drain = drain_pipe(guard.log_pipe_read);
                        FAIL("server died while handling a live HTTP request:\n" + drain);
                    }
                    REQUIRE(status.has_value());
                    REQUIRE(*status == 200);
                }

                // Request graceful shutdown.
                ::kill(guard.pid, SIGTERM);

                // Wait up to 10 s for clean exit; the destructor SIGKILLs if needed.
                auto exit_status = int{};
                auto const exited = wait_for_exit(guard.pid, std::chrono::seconds{10}, exit_status);

                // Drain any remaining log output for debugging shutdown failures.
                if (!exited || !((WIFEXITED(exit_status) && WEXITSTATUS(exit_status) == 0) ||
                                 (WIFSIGNALED(exit_status) && WTERMSIG(exit_status) == SIGTERM)))
                {
                    auto const drain = drain_pipe(guard.log_pipe_read);
                    WARN("server log:\n" + drain);
                    WARN("exit_status raw=" + std::to_string(exit_status) +
                         " exited=" + std::string{exited ? "true" : "false"} +
                         " signaled=" + std::string{WIFSIGNALED(exit_status) ? "true" : "false"} +
                         " signal=" + std::to_string(WIFSIGNALED(exit_status) ? WTERMSIG(exit_status) : 0) +
                         " exitcode=" + std::to_string(WIFEXITED(exit_status) ? WEXITSTATUS(exit_status) : -1));
                }

                guard.pid = -1; // already reaped; prevent double-kill in destructor

                REQUIRE(exited);
                // Accept graceful exit (status 0) or termination by the signal we sent.
                auto const clean_exit = (WIFEXITED(exit_status) && WEXITSTATUS(exit_status) == 0) ||
                                        (WIFSIGNALED(exit_status) && WTERMSIG(exit_status) == SIGTERM);
                REQUIRE(clean_exit);

                AND_THEN("the listener stops accepting traffic once the process has exited")
                {
                    // Completes "serves requests until stopped by the service
                    // manager": after the SIGTERM-driven shutdown above, the
                    // port must no longer answer. A listening socket that
                    // outlived process exit would mean the shutdown path is
                    // not actually releasing the bind — connect() against a
                    // closed port fails immediately (ECONNREFUSED), so this
                    // does not depend on any TIME_WAIT timing.
                    auto const status_after_exit =
                        http_get_status("127.0.0.1", client_port, "/_matrix/client/versions", std::chrono::seconds{2});
                    REQUIRE_FALSE(status_after_exit.has_value());
                }
            }
        }
    }
}
