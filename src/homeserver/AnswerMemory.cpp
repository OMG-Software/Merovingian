// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/homeserver/AnswerMemory.hpp"

#include "merovingian/canonicaljson/Serializer.hpp"
#include "merovingian/core/ParseMemoryGate.hpp"
#include "merovingian/core/ParseMemoryPermit.hpp"
#include "merovingian/homeserver/ClientServerRuntime.hpp"
#include "merovingian/homeserver/StateEventRefs.hpp"

#include <cstddef>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>

namespace merovingian::homeserver
{
namespace
{

    // The members that the client form adds to a stored document, and the bookkeeping of the row until it is written.
    constexpr auto document_overhead_bytes = std::uint64_t{384U};
    constexpr auto added_text_bytes = document_overhead_bytes / 2U;
    constexpr auto copied_copies = std::uint64_t{3U};
    constexpr auto state_event_copies = std::uint64_t{2U};
    constexpr auto finished_text_copies = std::uint64_t{2U};

    // The costly answers of each user that are in progress.
    class AnswersInProgress final
    {
    public:
        [[nodiscard]] auto try_enter(std::string const& user_id, bool large) -> bool
        {
            auto const lock = std::lock_guard{m_mutex};
            auto& counts = m_counts[user_id];
            if (counts.all == max_costly_answers_per_user || (large && counts.large == max_large_answers_per_user))
            {
                return false;
            }
            ++counts.all;
            counts.large += large ? 1U : 0U;
            return true;
        }

        auto leave(std::string const& user_id, bool large) noexcept -> void
        {
            auto const lock = std::lock_guard{m_mutex};
            auto const held = m_counts.find(user_id);
            held->second.large -= large ? 1U : 0U;
            if (--held->second.all == 0U)
            {
                m_counts.erase(held);
            }
        }

    private:
        struct Counts final
        {
            std::size_t all{0U};
            std::size_t large{0U};
        };

        std::mutex m_mutex{};
        std::unordered_map<std::string, Counts> m_counts{};
    };

    // It belongs to the process, as the gate beside it does.
    [[nodiscard]] auto answers_in_progress() -> AnswersInProgress&
    {
        static auto answers = AnswersInProgress{};
        return answers;
    }

    // What an answer holds until it is written: its share of the memory and, if it is costly, its user's place.
    class HeldAnswer final
    {
    public:
        explicit HeldAnswer(core::ParseMemoryPermit memory) noexcept
            : m_memory{std::move(memory)}
        {
        }

        HeldAnswer(HeldAnswer const&) = delete;
        HeldAnswer(HeldAnswer&&) = delete;
        auto operator=(HeldAnswer const&) -> HeldAnswer& = delete;
        auto operator=(HeldAnswer&&) -> HeldAnswer& = delete;
        ~HeldAnswer()
        {
            if (m_has_place)
            {
                answers_in_progress().leave(m_user_id, m_large);
            }
        }

        [[nodiscard]] auto take_place(std::string_view user_id) -> bool
        {
            m_user_id = user_id;
            m_large = m_memory.held_bytes() > large_answer_cost;
            m_has_place = answers_in_progress().try_enter(m_user_id, m_large);
            return m_has_place;
        }

        [[nodiscard]] auto memory() noexcept -> core::ParseMemoryPermit&
        {
            return m_memory;
        }

    private:
        core::ParseMemoryPermit m_memory;
        std::string m_user_id{};
        bool m_large{false};
        bool m_has_place{false};
    };

} // namespace

auto AnswerCost::add_copied(std::string_view json, std::initializer_list<std::string_view> names) -> void
{
    auto text_bytes = std::uint64_t{json.size()};
    for (auto const name : names)
    {
        text_bytes += canonicaljson::json_string_bytes(name);
    }
    m_bytes += (text_bytes * copied_copies) + document_overhead_bytes;
    m_body_bytes += text_bytes + added_text_bytes;
}

auto AnswerCost::add_state_events(StateEventRefs const& refs) -> void
{
    m_bytes += (refs.text_bytes() * state_event_copies) + (refs.refs().size() * document_overhead_bytes);
    m_body_bytes += refs.text_bytes() + (refs.refs().size() * added_text_bytes);
}

auto AnswerCost::add_text(std::uint64_t text_bytes) -> void
{
    m_bytes += text_bytes * finished_text_copies;
    m_body_bytes += text_bytes;
}

auto AnswerCost::bytes() const noexcept -> std::uint64_t
{
    return m_bytes;
}

auto AnswerCost::body_bytes() const noexcept -> std::uint64_t
{
    return m_body_bytes;
}

auto acquire_answer_memory(std::string_view user_id, AnswerCost const& cost) -> AnswerPermit
{
    auto& gate = cost.bytes() > core::max_shared_answer_cost ? core::ParseMemoryGate::for_large_answers()
                                                             : core::ParseMemoryGate::for_answers();
    auto permit = gate.try_acquire(cost.bytes());
    if (!permit.has_value())
    {
        return nullptr;
    }
    auto const held = std::make_shared<HeldAnswer>(std::move(*permit)); // SHARED_PTR: reviewed — LocalHttpResponse
    if (held->memory().held_bytes() != 0U && !held->take_place(user_id))
    {
        return nullptr;
    }
    return {held, &held->memory()};
}

auto keep_memory_of_body(AnswerPermit const& memory, std::string const& body) noexcept -> void
{
    // Its size and not its capacity: memory that was reserved and never written is not in use.
    if (memory != nullptr)
    {
        memory->shrink_to(body.size());
    }
}

auto answer_memory_refusal() -> LocalHttpResponse
{
    constexpr auto retry_after_ms = std::uint32_t{2000U};
    return {429U,
            matrix_error("M_LIMIT_EXCEEDED", "the server is busy with other large answers; try again later",
                         retry_after_ms),
            {{"Retry-After", std::to_string(retry_after_ms / 1000U)}}};
}

} // namespace merovingian::homeserver
