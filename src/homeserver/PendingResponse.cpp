// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/PendingResponse.hpp"

#include "merovingian/core/ParseMemoryPermit.hpp"
#include "merovingian/database/MediaBlobRead.hpp"
#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/homeserver/StreamedBody.hpp"
#include "merovingian/homeserver/StreamedBodyResult.hpp"
#include "merovingian/http/ResponseWrite.hpp"
#include "merovingian/observability/LogEventSeverity.hpp"
#include "merovingian/observability/SingleLog.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace merovingian::homeserver
{

PendingResponse::PendingResponse(std::string head, LocalHttpResponse response, bool keep_connection,
                                 HttpServeTuning const& tuning)
    : m_text{std::move(head)}
    , m_response{std::move(response)}
    , m_grace{tuning.response_write_grace}
    , m_min_bytes_per_second{tuning.response_min_bytes_per_second}
    , m_deadline{deadline_for(m_response.body.size())}
    , m_keep_connection{keep_connection}
{
    // One write for a small response. A copy of a large body would be held for as long as the client reads.
    if (!m_response.body_stream.has_value() && m_response.body.size() <= http::response_write_piece_bytes)
    {
        m_text.append(m_response.body);
        m_response.body.clear();
    }
}

auto PendingResponse::advance(Writer const& write) -> Progress
{
    if (auto const text = drain(m_text, m_text_taken, write); text != Progress::complete)
    {
        return text;
    }
    if (m_response.body_stream.has_value())
    {
        return advance_stream(write);
    }
    return drain(m_response.body, m_body_taken, write);
}

auto PendingResponse::drain(std::string_view data, std::size_t& taken, Writer const& write) const -> Progress
{
    auto lost = false;
    auto expired = false;
    auto const all = http::write_in_pieces(
        data.substr(taken),
        [&](std::string_view piece) {
            auto const sent = write(piece);
            lost = !sent.has_value();
            taken += sent.value_or(0U);
            return static_cast<std::ptrdiff_t>(sent.value_or(0U));
        },
        [&] {
            expired = std::chrono::steady_clock::now() >= m_deadline;
            return expired;
        });
    if (all)
    {
        return Progress::complete;
    }
    return lost || expired ? Progress::failed : Progress::blocked;
}

auto PendingResponse::advance_stream(Writer const& write) -> Progress
{
    if (!m_response.body_stream.has_value())
    {
        return Progress::failed;
    }
    auto const& source = *m_response.body_stream;
    auto stopped = Progress::complete;
    // Where this call starts to read: write_streamed_body counts from there.
    auto const start = m_stream_read;
    auto const result = write_streamed_body(
        source.size_bytes - start, database::media_blob_chunk_bytes,
        [&source, start](std::uint64_t offset, std::size_t length) {
            return database::read_media_blob_chunk(source.blob, source.size_bytes, start + offset, length);
        },
        [&](std::string_view chunk) {
            m_stream_read += chunk.size();
            m_deadline = deadline_for(chunk.size());
            auto taken = std::size_t{0U};
            stopped = drain(chunk, taken, write);
            if (stopped == Progress::blocked)
            {
                m_text.assign(chunk.substr(taken));
                m_text_taken = 0U;
            }
            return stopped == Progress::complete;
        });
    switch (result)
    {
    case StreamedBodyResult::complete:
        return Progress::complete;
    case StreamedBodyResult::write_failed:
        return stopped;
    case StreamedBodyResult::read_failed:
        break;
    }
    // The status line is gone, so the only answer left is to close the connection.
    observability::log_diagnostic(
        "http_server", "response.stream_read_failed",
        {
            {"storage_id", source.blob.storage_id,            false},
            {"size_bytes", std::to_string(source.size_bytes), false}
    },
        observability::LogEventSeverity::error);
    return Progress::failed;
}

auto PendingResponse::deadline_for(std::uint64_t bytes) const -> std::chrono::steady_clock::time_point
{
    return std::chrono::steady_clock::now() + http::response_write_allowance(bytes, m_grace, m_min_bytes_per_second);
}

auto PendingResponse::deadline() const noexcept -> std::chrono::steady_clock::time_point
{
    return m_deadline;
}

auto PendingResponse::keeps_connection() const noexcept -> bool
{
    return m_keep_connection;
}

auto PendingResponse::uncounted_bytes() const noexcept -> std::uint64_t
{
    if (m_response.body_stream.has_value())
    {
        return m_text.size() + database::media_blob_chunk_bytes;
    }
    auto const held = static_cast<std::uint64_t>(m_text.size()) + m_response.body.size();
    auto const counted = m_response.memory == nullptr ? std::uint64_t{0U} : m_response.memory->held_bytes();
    return held > counted ? held - counted : 0U;
}

} // namespace merovingian::homeserver
