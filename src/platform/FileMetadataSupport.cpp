// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/platform/FileMetadataSupport.hpp"

#include "merovingian/observability/LogEventSeverity.hpp"
#include "merovingian/observability/SingleLog.hpp"
#include "merovingian/observability/StructuredLogField.hpp"
#include "merovingian/platform/FileKind.hpp"
#include "merovingian/platform/FileMetadata.hpp"
#include "merovingian/platform/FileMetadataResult.hpp"
#include "merovingian/platform/PosixFileMode.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <new>
#include <string>
#include <utility>
#include <vector>

namespace merovingian::platform
{
namespace
{

    [[nodiscard]] auto to_file_kind(mode_t mode) noexcept -> FileKind
    {
        if (S_ISREG(mode))
        {
            return FileKind::regular;
        }

        if (S_ISDIR(mode))
        {
            return FileKind::directory;
        }

        if (S_ISLNK(mode))
        {
            return FileKind::symlink;
        }

        return FileKind::other;
    }

    [[nodiscard]] auto to_file_mode(mode_t mode) noexcept -> PosixFileMode
    {
        return {
            (mode & S_IRUSR) != 0, (mode & S_IWUSR) != 0, (mode & S_IXUSR) != 0,
            (mode & S_IRGRP) != 0, (mode & S_IWGRP) != 0, (mode & S_IXGRP) != 0,
            (mode & S_IROTH) != 0, (mode & S_IWOTH) != 0, (mode & S_IXOTH) != 0,
        };
    }

    [[nodiscard]] auto has_execute_bit(PosixFileMode const& mode) noexcept -> bool
    {
        return mode.owner_execute || mode.group_execute || mode.other_execute;
    }

    // What a secret file was the last time it was read: enough to tell a
    // replaced or edited file from the same one (ADR-0888).
    struct SecretFileIdentity final
    {
        std::uintmax_t device{};
        std::uintmax_t inode{};
        std::intmax_t size{};
        std::intmax_t modified_seconds{};
        std::intmax_t modified_nanoseconds{};
        std::intmax_t changed_seconds{};
        std::intmax_t changed_nanoseconds{};

        [[nodiscard]] friend auto operator==(SecretFileIdentity const&,
                                             SecretFileIdentity const&) noexcept -> bool = default;
    };

    // Remembered per configuration key and path, so two keys that name one file
    // (two listeners sharing a TLS key) each log their own first read (ADR-0888).
    struct SeenSecretFile final
    {
        std::string name{};
        std::string path{};
        SecretFileIdentity identity{};
    };

    // At most this many paths are remembered. Secret paths come from the
    // configuration, so a real server has a handful; past the cap the oldest is
    // forgotten, and a later read of it is logged at info again: never less.
    constexpr auto max_remembered_secret_files = std::size_t{256U};

    // Namespace scope, not a function-local static: reads happen on many threads.
    std::mutex seen_secret_files_mutex{};
    std::vector<SeenSecretFile> seen_secret_files{};

    [[nodiscard]] auto secret_file_identity(struct stat const& info) noexcept -> SecretFileIdentity
    {
        return {
            static_cast<std::uintmax_t>(info.st_dev),
            static_cast<std::uintmax_t>(info.st_ino),
            static_cast<std::intmax_t>(info.st_size),
            static_cast<std::intmax_t>(info.st_mtime),
#if defined(__APPLE__)
            static_cast<std::intmax_t>(info.st_mtimespec.tv_nsec),
            static_cast<std::intmax_t>(info.st_ctime),
            static_cast<std::intmax_t>(info.st_ctimespec.tv_nsec),
#else
            static_cast<std::intmax_t>(info.st_mtim.tv_nsec), static_cast<std::intmax_t>(info.st_ctime),
            static_cast<std::intmax_t>(info.st_ctim.tv_nsec),
#endif
        };
    }

    enum class SecretFileChange : std::uint8_t
    {
        added,
        changed,
        unchanged,
    };

    // The `change` field's value.
    [[nodiscard]] auto secret_file_change_text(SecretFileChange change) noexcept -> std::string_view
    {
        switch (change)
        {
        case SecretFileChange::added:
            return "new";
        case SecretFileChange::changed:
            return "changed";
        case SecretFileChange::unchanged:
            break;
        }
        return "unchanged";
    }

    // Records the identity read for `path` under `name` and says how it compares
    // with the last read under that name and path. One lock covers the lookup
    // and the update, so concurrent first reads of one file give exactly one
    // `added`.
    [[nodiscard]] auto remember_secret_file(std::string_view name, std::string_view path,
                                            SecretFileIdentity const& identity) -> SecretFileChange
    {
        auto const lock = std::scoped_lock{seen_secret_files_mutex};
        auto const seen = std::ranges::find_if(seen_secret_files, [name, path](SeenSecretFile const& entry) {
            return entry.name == name && entry.path == path;
        });
        if (seen != seen_secret_files.end())
        {
            if (seen->identity == identity)
            {
                return SecretFileChange::unchanged;
            }
            seen->identity = identity;
            return SecretFileChange::changed;
        }
        if (seen_secret_files.size() >= max_remembered_secret_files)
        {
            seen_secret_files.erase(seen_secret_files.begin());
        }
        seen_secret_files.push_back(SeenSecretFile{std::string{name}, std::string{path}, identity});
        return SecretFileChange::added;
    }

    // CASA 6.7.1: a secret load is logged by the key that names it and its
    // path, never its content (ADR-0888).
    auto log_secret_file_loaded(std::string_view name, std::string_view path, struct stat const& info) -> void
    {
        auto const change = remember_secret_file(name, path, secret_file_identity(info));
        observability::log_diagnostic("secret_files", "secret_file.loaded",
                                      {
                                          {"name",   std::string{name},                            false},
                                          {"path",   std::string{path},                            false},
                                          {"change", std::string{secret_file_change_text(change)}, false},
        },
                                      change == SecretFileChange::unchanged ? observability::LogEventSeverity::debug
                                                                            : observability::LogEventSeverity::info);
    }

    // The checked read, unlogged: the public readers log once on success.
    // `info` is the descriptor's fstat, taken before the read.
    [[nodiscard]] auto read_checked_secret(core::FileDescriptor const& file, std::size_t max_bytes,
                                           struct stat& info) -> std::optional<core::SecretBuffer>
    try
    {
        if (!file.valid() || ::fstat(file.get(), &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != ::geteuid() ||
            (info.st_mode & 07777) != 0400 || info.st_size <= 0 ||
            static_cast<std::uintmax_t>(info.st_size) > max_bytes)
        {
            return std::nullopt;
        }
        auto secret = core::SecretBuffer{static_cast<std::size_t>(info.st_size)};
        if (!secret.is_locked())
        {
            return std::nullopt;
        }
        auto total = std::size_t{0U};
        while (total < secret.bytes().size())
        {
            auto const count = ::read(file.get(), secret.bytes().data() + total, secret.bytes().size() - total);
            if (count < 0 && errno == EINTR)
            {
                continue;
            }
            if (count <= 0)
            {
                return std::nullopt;
            }
            total += static_cast<std::size_t>(count);
        }
        // A growing file must not be silently truncated at its original stat size.
        auto extra = core::SecretBuffer{1U};
        if (!extra.is_locked())
        {
            return std::nullopt;
        }
        auto count = ssize_t{};
        do
        {
            count = ::read(file.get(), extra.bytes().data(), 1U);
        } while (count < 0 && errno == EINTR);
        if (count != 0)
        {
            return std::nullopt;
        }
        return secret;
    }
    catch (std::bad_alloc const&)
    {
        return std::nullopt;
    }

    [[nodiscard]] auto read_checked_secret(std::string_view path, std::size_t max_bytes,
                                           struct stat& info) -> std::optional<core::SecretBuffer>
    {
        auto const file = open_secure_secret_file(path);
        if (!file)
        {
            return std::nullopt;
        }
        return read_checked_secret(*file, max_bytes, info);
    }

} // namespace

auto open_secure_secret_file(std::string_view path) -> std::optional<core::FileDescriptor>
{
    if (path.empty() || path.find('\0') != std::string_view::npos)
    {
        errno = EINVAL;
        return std::nullopt;
    }
    auto file = core::FileDescriptor{::open(std::string{path}.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)};
    if (!file.valid())
    {
        return std::nullopt;
    }
    struct stat info
    {
    };
    if (::fstat(file.get(), &info) != 0 || !S_ISREG(info.st_mode) || info.st_uid != ::geteuid() ||
        (info.st_mode & 07777) != 0400)
    {
        errno = EACCES;
        return std::nullopt;
    }
    return file;
}

auto read_secure_secret_file(core::FileDescriptor const& file, std::string_view name, std::string_view path,
                             std::size_t max_bytes) -> std::optional<core::SecretBuffer>
try
{
    struct stat info
    {
    };
    auto secret = read_checked_secret(file, max_bytes, info);
    if (secret)
    {
        log_secret_file_loaded(name, path, info);
    }
    return secret;
}
catch (std::bad_alloc const&)
{
    // Recording the load allocates. A load that cannot be logged is refused,
    // like any other allocation failure here: the secret is wiped and the
    // caller gets its normal unavailable-secret answer (ADR-0888).
    return std::nullopt;
}

auto read_secure_secret_file(std::string_view name, std::string_view path,
                             std::size_t max_bytes) -> std::optional<core::SecretBuffer>
try
{
    struct stat info
    {
    };
    auto secret = read_checked_secret(path, max_bytes, info);
    if (secret)
    {
        log_secret_file_loaded(name, path, info);
    }
    return secret;
}
catch (std::bad_alloc const&)
{
    // Recording the load allocates. A load that cannot be logged is refused,
    // like any other allocation failure here: the secret is wiped and the
    // caller gets its normal unavailable-secret answer (ADR-0888).
    return std::nullopt;
}

auto read_secure_secret_line(std::string_view name, std::string_view path,
                             std::size_t max_bytes) -> std::optional<core::SecretBuffer>
try
{
    struct stat info
    {
    };
    auto file = read_checked_secret(path, max_bytes, info);
    if (!file)
    {
        return std::nullopt;
    }
    auto line = file->bytes();
    auto const newline = std::find(line.begin(), line.end(), static_cast<std::uint8_t>('\n'));
    line = line.first(static_cast<std::size_t>(newline - line.begin()));
    while (!line.empty() && line.back() == '\r')
    {
        line = line.first(line.size() - 1U);
    }
    if (line.empty() || std::find(line.begin(), line.end(), 0U) != line.end())
    {
        return std::nullopt;
    }
    auto secret = core::SecretBuffer{line};
    if (!secret.is_locked())
    {
        return std::nullopt;
    }
    log_secret_file_loaded(name, path, info);
    return secret;
}
catch (std::bad_alloc const&)
{
    return std::nullopt;
}

auto read_posix_file_metadata(std::string const& path) -> FileMetadataResult
{
    struct stat stat_buffer{};
    if (::lstat(path.c_str(), &stat_buffer) != 0)
    {
        if (errno == ENOENT)
        {
            return {
                FileMetadata{FileKind::missing, {}, 0U},
                {}
            };
        }

        return {{}, std::strerror(errno)};
    }

    return {
        FileMetadata{to_file_kind(stat_buffer.st_mode), to_file_mode(stat_buffer.st_mode),
                     static_cast<std::uintmax_t>(stat_buffer.st_size)},
        {}
    };
}

auto is_secure_config_file(FileMetadata const& metadata) noexcept -> bool
{
    return metadata.kind == FileKind::regular && !metadata.mode.group_write && !metadata.mode.other_write &&
           !has_execute_bit(metadata.mode);
}

auto is_secure_secret_file(FileMetadata const& metadata) noexcept -> bool
{
    // Owner-read-only, as docs/hardening.md has always specified. 0.12.5 audit,
    // finding 22: owner_write was not checked, so a 0600 secret was accepted
    // despite the documented rule. The write bit matters because the service
    // account is also the account a compromised worker runs as: leaving it
    // writable lets an attacker who reaches code execution substitute a master
    // key of their choosing and then decrypt or re-sign at will. 0400 costs an
    // operator nothing — the file is never written after provisioning.
    return metadata.kind == FileKind::regular && metadata.mode.owner_read && !metadata.mode.owner_write &&
           !metadata.mode.group_read && !metadata.mode.group_write && !metadata.mode.group_execute &&
           !metadata.mode.other_read && !metadata.mode.other_write && !metadata.mode.other_execute &&
           !has_execute_bit(metadata.mode);
}

} // namespace merovingian::platform
