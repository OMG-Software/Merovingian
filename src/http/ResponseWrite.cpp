// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/http/ResponseWrite.hpp"

namespace merovingian::http
{

auto write_in_pieces(std::string_view data, PieceWriter const& write, std::function<bool()> const& expired) -> bool
{
    while (!data.empty())
    {
        if (expired())
        {
            return false;
        }
        auto const sent = write(data.substr(0U, response_write_piece_bytes));
        if (sent <= 0)
        {
            return false;
        }
        data.remove_prefix(static_cast<std::size_t>(sent));
    }
    return true;
}

} // namespace merovingian::http
