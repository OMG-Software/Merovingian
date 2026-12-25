// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "OwnerReadOnlyFile.hpp"
#include "TempDirectory.hpp"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <filesystem>
#include <mutex>
#include <random>
#include <string>
#include <string_view>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

#include <sodium.h>
#include <sys/types.h>
#include <unistd.h>

namespace merovingian::tests
{

// The files it holds are removed when it is destroyed, but only in the process
// `owner` names: a child forked from that process that leaves through exit()
// runs the same destructor, and must not remove a file its parent still uses.
class FilesRemovedByOwner final
{
public:
    explicit FilesRemovedByOwner(pid_t owner) noexcept
        : m_owner{owner}
    {
    }
    FilesRemovedByOwner(FilesRemovedByOwner const& other) = delete;
    auto operator=(FilesRemovedByOwner const& other) -> FilesRemovedByOwner& = delete;
    FilesRemovedByOwner(FilesRemovedByOwner&& other) = delete;
    auto operator=(FilesRemovedByOwner&& other) -> FilesRemovedByOwner& = delete;
    ~FilesRemovedByOwner() noexcept
    {
        if (::getpid() != m_owner)
        {
            return;
        }
        auto const lock = std::lock_guard{m_mutex};
        for (auto const& path : m_paths)
        {
            auto error = std::error_code{};
            std::ignore = std::filesystem::remove(path, error);
        }
    }

    auto add(std::filesystem::path path) -> void
    {
        auto const lock = std::lock_guard{m_mutex};
        m_paths.push_back(std::move(path));
    }

    [[nodiscard]] auto holds(std::filesystem::path const& path) -> bool
    {
        auto const lock = std::lock_guard{m_mutex};
        return std::ranges::find(m_paths, path) != m_paths.end();
    }

private:
    pid_t m_owner;
    std::mutex m_mutex;
    std::vector<std::filesystem::path> m_paths;
};

// The master key files this process wrote, removed when it exits normally. A
// process that is killed or aborts leaves its files behind. Made before the
// first key file, so it is destroyed after anything that read a key file.
inline auto master_key_files_removed_at_exit() -> FilesRemovedByOwner&
{
    static auto files = FilesRemovedByOwner{::getpid()};
    return files;
}

// Write a unique 256-bit master key file to the system temp directory and return
// its path. The file stays until this process exits, then is removed. Each call produces a distinct file so parallel
// meson test jobs do not overwrite each other's key material.
inline auto master_key_file() -> std::string
{
    static auto const s_salt = std::random_device{}();
    static std::atomic<unsigned> s_counter{0U};
    auto const filename =
        "merovingian-master-" + std::to_string(s_salt) + "-" + std::to_string(s_counter.fetch_add(1U)) + ".key";
    auto& removed_at_exit = master_key_files_removed_at_exit();
    auto const path = temporary_directory() / filename;
    removed_at_exit.add(path);
    auto key = std::vector<unsigned char>(crypto_generichash_KEYBYTES);
    randombytes_buf(key.data(), key.size());
    write_owner_read_only_file(path, std::string_view{reinterpret_cast<char const*>(key.data()), key.size()});
    return path.string();
}

// One master key file per test process, created on first use.
//
// Since 0.12.5 a server refuses to mint a signing secret it cannot encrypt at
// rest, so every fixture that starts a runtime needs a master key configured.
// It must be the *same* key for the whole process: a test that stops and
// restarts a runtime over the same store has to decrypt the signing secret the
// first run wrote, which a freshly generated key would not do.
inline auto shared_master_key_file() -> std::string
{
    static auto const path = master_key_file();
    return path;
}

} // namespace merovingian::tests
