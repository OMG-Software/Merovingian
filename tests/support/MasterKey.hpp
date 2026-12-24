// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "TempDirectory.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <random>
#include <stdexcept>
#include <string>
#include <system_error>
#include <tuple>
#include <utility>
#include <vector>

#include <sodium.h>
#include <sys/stat.h>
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
        : owner_{owner}
    {
    }
    FilesRemovedByOwner(FilesRemovedByOwner const& other) = delete;
    auto operator=(FilesRemovedByOwner const& other) -> FilesRemovedByOwner& = delete;
    FilesRemovedByOwner(FilesRemovedByOwner&& other) = delete;
    auto operator=(FilesRemovedByOwner&& other) -> FilesRemovedByOwner& = delete;
    ~FilesRemovedByOwner() noexcept
    {
        if (::getpid() != owner_)
        {
            return;
        }
        auto const lock = std::lock_guard{mutex_};
        for (auto const& path : paths_)
        {
            auto error = std::error_code{};
            std::ignore = std::filesystem::remove(path, error);
        }
    }

    auto add(std::filesystem::path path) -> void
    {
        auto const lock = std::lock_guard{mutex_};
        paths_.push_back(std::move(path));
    }

    [[nodiscard]] auto holds(std::filesystem::path const& path) -> bool
    {
        auto const lock = std::lock_guard{mutex_};
        return std::ranges::find(paths_, path) != paths_.end();
    }

private:
    pid_t owner_;
    std::mutex mutex_;
    std::vector<std::filesystem::path> paths_;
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
    auto output = std::ofstream{path, std::ios::binary};

    auto key = std::vector<unsigned char>(crypto_generichash_KEYBYTES);
    randombytes_buf(key.data(), key.size());
    output.write(reinterpret_cast<char const*>(key.data()), static_cast<std::streamsize>(key.size()));
    output.close();
    if (::chmod(path.c_str(), S_IRUSR) != 0)
    {
        throw std::runtime_error("failed to chmod master key file to 0400: " + std::string(std::strerror(errno)));
    }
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
