// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/homeserver/HttpServeTuning.hpp"
#include "merovingian/homeserver/LocalHttpResponse.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace merovingian::homeserver
{

// One response on its way to a client, and how much of it the client has taken (ADR-0970). It is written as far as the
// socket takes it without waiting, by whichever thread has the connection; what is left waits with the connection and
// no thread. The body is written from the response itself, and only a small one is copied, to go out with its head
// (ADR-0937). A streamed body is read from the database one chunk at a time, and at most one is held (ADR-0574).
class PendingResponse final
{
public:
    enum class Progress : std::uint8_t
    {
        // All of it was taken.
        complete,
        // The socket takes no more now.
        blocked,
        // The client is gone or too slow, or the body could not be read: the connection is to be closed.
        failed,
    };

    // Gives the socket some bytes and returns how many it took, 0 when it takes none now, nullopt when the connection
    // is lost. It must not wait.
    using Writer = std::function<std::optional<std::size_t>(std::string_view)>;

    // `head` is the formatted head. With `keep_connection` the connection is kept once all is written.
    PendingResponse(std::string head, LocalHttpResponse response, bool keep_connection, HttpServeTuning const& tuning);

    PendingResponse(PendingResponse const&) = delete;
    auto operator=(PendingResponse const&) -> PendingResponse& = delete;
    PendingResponse(PendingResponse&&) noexcept = default;
    auto operator=(PendingResponse&&) noexcept -> PendingResponse& = default;
    ~PendingResponse() = default;

    // Writes until the response is complete, the socket takes no more, or the deadline has passed.
    [[nodiscard]] auto advance(Writer const& write) -> Progress;

    // When the client must have taken what is being written: the whole response, or for a streamed body the chunk.
    [[nodiscard]] auto deadline() const noexcept -> std::chrono::steady_clock::time_point;
    [[nodiscard]] auto keeps_connection() const noexcept -> bool;
    // The memory it holds that no budget for costly answers counts (ADR-0932).
    [[nodiscard]] auto uncounted_bytes() const noexcept -> std::uint64_t;

private:
    // Writes `data` from `taken` on, and moves `taken`.
    [[nodiscard]] auto drain(std::string_view data, std::size_t& taken, Writer const& write) const -> Progress;
    [[nodiscard]] auto advance_stream(Writer const& write) -> Progress;
    [[nodiscard]] auto deadline_for(std::uint64_t bytes) const -> std::chrono::steady_clock::time_point;

    // The head, with a small body behind it; later the chunk of a streamed body the client has not taken yet.
    std::string m_text;
    LocalHttpResponse m_response;
    std::size_t m_text_taken{0U};
    std::size_t m_body_taken{0U};
    // The bytes of a streamed body that were read from the database.
    std::uint64_t m_stream_read{0U};
    std::chrono::milliseconds m_grace;
    std::uint64_t m_min_bytes_per_second;
    std::chrono::steady_clock::time_point m_deadline;
    bool m_keep_connection;
};

} // namespace merovingian::homeserver
