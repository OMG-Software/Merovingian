// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/core/FileDescriptor.hpp"
#include "merovingian/core/SecretBuffer.hpp"
#include "merovingian/platform/FileMetadata.hpp"
#include "merovingian/platform/FileMetadataResult.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace merovingian::platform
{

// Validate the opened object, not a path inspected before opening. The caller
// may read or identify the same descriptor without reopening a replaceable path.
[[nodiscard]] auto open_secure_secret_file(std::string_view path) -> std::optional<core::FileDescriptor>;

// Every read of a secret file goes through one of these three (CASA 6.7.1,
// ADR-0888). `name` is the configuration key or flag that names the file (for
// example `server.email.password_file`) and `path` is the file's path; neither
// may be secret. A successful read logs `secret_file.loaded` under the
// `secret_files` module with `name`, `path` and `change`: at info when the file
// is new to this process or its identity (device, inode, size, modification
// and change times) differs from the last read under that name and path, at
// debug when it is unchanged. A refused read logs nothing here; the caller
// reports it. A load that cannot be logged (allocation failure) is refused. The
// content is never logged.
[[nodiscard]] auto read_secure_secret_file(core::FileDescriptor const& file, std::string_view name,
                                           std::string_view path,
                                           std::size_t max_bytes) -> std::optional<core::SecretBuffer>;
[[nodiscard]] auto read_secure_secret_file(std::string_view name, std::string_view path,
                                           std::size_t max_bytes) -> std::optional<core::SecretBuffer>;
// Bounded text-file variant: first line only, CRLF stripped, empty/NUL refused.
[[nodiscard]] auto read_secure_secret_line(std::string_view name, std::string_view path,
                                           std::size_t max_bytes) -> std::optional<core::SecretBuffer>;

[[nodiscard]] auto read_posix_file_metadata(std::string const& path) -> FileMetadataResult;
[[nodiscard]] auto is_secure_config_file(FileMetadata const& metadata) noexcept -> bool;
[[nodiscard]] auto is_secure_secret_file(FileMetadata const& metadata) noexcept -> bool;

} // namespace merovingian::platform
