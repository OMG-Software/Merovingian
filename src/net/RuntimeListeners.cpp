// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/net/RuntimeListeners.hpp"

#include "merovingian/net/ListenerPlan.hpp"
#include "merovingian/net/ListenerRole.hpp"

#include <utility>

namespace merovingian::net
{

RuntimeListeners::RuntimeListeners(std::vector<ListenerPlan> plans)
    : m_plans{std::move(plans)}
{
}

auto RuntimeListeners::plans() const noexcept -> std::vector<ListenerPlan> const&
{
    return m_plans;
}

auto RuntimeListeners::count() const noexcept -> std::size_t
{
    return m_plans.size();
}

auto RuntimeListeners::empty() const noexcept -> bool
{
    return m_plans.empty();
}

auto make_runtime_listeners(config::Config const& config) -> RuntimeListeners
{
    auto plans = std::vector<ListenerPlan>{};
    plans.reserve(3U);

    plans.push_back({ListenerRole::client, config.listeners().client.bind, config.listeners().client.tls,
                     config.listeners().client.reverse_proxy, config.listeners().client.tls_certificate_file,
                     config.listeners().client.tls_private_key_file});

    if (config.security().federation.enabled)
    {
        plans.push_back({ListenerRole::federation, config.listeners().federation.bind,
                         config.listeners().federation.tls, config.listeners().federation.reverse_proxy,
                         config.listeners().federation.tls_certificate_file,
                         config.listeners().federation.tls_private_key_file});
    }

    // G3 (ADR-0881): the operator routes are served here and nowhere else. A local reverse proxy is never assumed.
    if (auto const& admin = config.listeners().admin; admin.enabled)
    {
        plans.push_back({ListenerRole::admin, admin.bind, admin.tls, false, admin.tls_certificate_file,
                         admin.tls_private_key_file});
    }

    return RuntimeListeners{std::move(plans)};
}

auto listener_role_name(ListenerRole role) noexcept -> char const*
{
    switch (role)
    {
    case ListenerRole::client:
        return "client";
    case ListenerRole::federation:
        return "federation";
    case ListenerRole::admin:
        return "admin";
    }

    return "unknown";
}

} // namespace merovingian::net
