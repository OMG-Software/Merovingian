// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/DeferredPduShares.hpp"

#include "merovingian/database/PersistentStore.hpp"
#include "merovingian/federation/DestinationDomain.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <tuple>
#include <utility>

namespace merovingian::homeserver
{
namespace
{

    // What the rows of an untrusted holder weigh against those of a trusted one.
    constexpr auto untrusted_weight = std::size_t{8U};

    // One retained row, with its domain and its host as positions in lists of holders.
    struct SharedRow final
    {
        std::size_t domain{0U};
        std::size_t host{0U};
        std::size_t bytes{0U};
        std::int64_t received_at_ms{0};
        bool same_room{false};
        bool gone{false};
    };

    // Numbers names in the order they are first seen.
    class Numbering final
    {
    public:
        [[nodiscard]] auto of(std::string name) -> std::size_t
        {
            return m_numbers.try_emplace(std::move(name), m_numbers.size()).first->second;
        }
        [[nodiscard]] auto numbers() const noexcept -> std::map<std::string, std::size_t> const&
        {
            return m_numbers;
        }

    private:
        std::map<std::string, std::size_t> m_numbers{};
    };

    enum class Limit : std::uint8_t
    {
        none,
        room_rows,
        all_rows,
        bytes,
    };

    // The limit `newcomer` would break beside the rows that are left.
    [[nodiscard]] auto broken_limit(std::vector<SharedRow> const& rows, SharedRow const& newcomer) noexcept -> Limit
    {
        auto count = std::size_t{0U};
        auto in_room = std::size_t{0U};
        auto bytes = newcomer.bytes;
        for (auto const& row : rows)
        {
            count += row.gone ? 0U : 1U;
            in_room += !row.gone && row.same_room ? 1U : 0U;
            bytes += row.gone ? 0U : row.bytes;
        }
        if (in_room >= database::max_deferred_pdus_per_room)
        {
            return Limit::room_rows;
        }
        if (count >= database::max_deferred_pdus_total)
        {
            return Limit::all_rows;
        }
        return bytes > database::max_deferred_pdu_json_bytes ? Limit::bytes : Limit::none;
    }

    // What `row` holds of what `limit` counts.
    [[nodiscard]] auto share_of(SharedRow const& row, Limit limit) noexcept -> std::size_t
    {
        if (row.gone || (limit == Limit::room_rows && !row.same_room))
        {
            return 0U;
        }
        return limit == Limit::bytes ? row.bytes : 1U;
    }

    // One holder of retained rows, weighed for one limit.
    struct Holder final
    {
        std::size_t weight{0U};
        // How many of its rows count.
        std::size_t rows{0U};
        // Its newest row that counts.
        std::size_t newest{0U};
        std::int64_t newest_received_at_ms{0};
    };

    // Who asks for room, among the holders that are compared.
    struct Asking final
    {
        std::size_t holder{0U};
        // What the newcomer adds to what its holder has of what is limited.
        std::size_t share{0U};
    };

    // The newest row of the holder that weighs most, of those that give way to `asking`: a holder of several rows when
    // it still weighs more than the asking one would with the newcomer, and a holder of one row only when it is of a
    // heavier, untrusted kind. Among equals, of the one whose newest row is the newest. `holder_of` names the holder of
    // a row, nullopt to leave the row out.
    template <typename HolderOf>
    [[nodiscard]] auto newest_of_heaviest(std::vector<SharedRow> const& rows, Limit limit,
                                          std::vector<std::size_t> const& weights, Asking const& asking,
                                          HolderOf const& holder_of) -> std::optional<std::size_t>
    {
        auto holders = std::vector<Holder>(weights.size());
        for (auto index = std::size_t{0U}; index < rows.size(); ++index)
        {
            auto const& row = rows[index];
            auto const share = share_of(row, limit);
            auto const number = std::invoke(holder_of, row);
            if (share == 0U || !number.has_value())
            {
                continue;
            }
            auto& holder = holders[*number];
            if (holder.rows == 0U || row.received_at_ms >= holder.newest_received_at_ms)
            {
                holder.newest = index;
                holder.newest_received_at_ms = row.received_at_ms;
            }
            ++holder.rows;
            holder.weight += share * weights[*number];
        }
        auto const own = holders[asking.holder].weight;
        auto const own_weight = weights[asking.holder];
        auto heaviest = std::optional<std::size_t>{};
        for (auto number = std::size_t{0U}; number < holders.size(); ++number)
        {
            auto const& holder = holders[number];
            auto const gives_way = holder.rows > 1U ? holder.weight > own + asking.share * own_weight
                                                    : weights[number] > own_weight && holder.weight > own;
            auto const rank = [&holders](std::size_t which) {
                auto const& ranked = holders[which];
                return std::tuple{ranked.weight, ranked.newest_received_at_ms, ranked.newest};
            };
            if (gives_way && (!heaviest.has_value() || std::invoke(rank, number) > std::invoke(rank, *heaviest)))
            {
                heaviest = number;
            }
        }
        return heaviest.has_value() ? std::optional{holders[*heaviest].newest} : std::nullopt;
    }

} // namespace

auto server_name_host(std::string_view server_name) noexcept -> std::string_view
{
    if (server_name.starts_with('['))
    {
        auto const end = server_name.find(']');
        return end == std::string_view::npos ? server_name : server_name.substr(0U, end + 1U);
    }
    return server_name.substr(0U, server_name.find(':'));
}

auto deferred_pdus_to_replace(
    std::vector<database::PersistentDeferredPdu> const& rows, database::PersistentDeferredPdu const& newcomer,
    std::function<bool(std::string_view domain)> const& trusted) -> std::optional<std::vector<std::string>>
{
    if (newcomer.pdu_json.size() > database::max_deferred_pdu_json_bytes)
    {
        return std::nullopt;
    }
    auto domains = Numbering{};
    auto hosts = Numbering{};
    auto const shared = [&](database::PersistentDeferredPdu const& row) {
        return SharedRow{.domain = domains.of(federation::destination_domain(row.origin)),
                         .host = hosts.of(std::string{server_name_host(row.origin)}),
                         .bytes = row.pdu_json.size(),
                         .received_at_ms = row.received_at_ms,
                         .same_room = row.room_id == newcomer.room_id};
    };
    auto left = std::vector<SharedRow>{};
    left.reserve(rows.size());
    for (auto const& row : rows)
    {
        left.push_back(std::invoke(shared, row));
    }
    auto const own = std::invoke(shared, newcomer);

    auto gone = std::vector<std::string>{};
    auto domain_weights = std::vector<std::size_t>{};
    auto const host_weights = std::vector<std::size_t>(hosts.numbers().size(), 1U);
    for (auto limit = broken_limit(left, own); limit != Limit::none; limit = broken_limit(left, own))
    {
        if (domain_weights.empty())
        {
            domain_weights.resize(domains.numbers().size());
            for (auto const& [domain, number] : domains.numbers())
            {
                domain_weights[number] = std::invoke(trusted, domain) ? 1U : untrusted_weight;
            }
        }
        auto const share = limit == Limit::bytes ? own.bytes : std::size_t{1U};
        auto victim =
            newest_of_heaviest(left, limit, domain_weights, Asking{own.domain, share}, [](SharedRow const& row) {
                return std::optional{row.domain};
            });
        if (!victim.has_value())
        {
            victim =
                newest_of_heaviest(left, limit, host_weights, Asking{own.host, share}, [&own](SharedRow const& row) {
                    return row.domain == own.domain ? std::optional{row.host} : std::nullopt;
                });
        }
        if (!victim.has_value())
        {
            return std::nullopt;
        }
        left[*victim].gone = true;
        gone.push_back(rows[*victim].event_id);
    }
    return gone;
}

} // namespace merovingian::homeserver
