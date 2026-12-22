// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

namespace merovingian::observability
{

// One value per operator route this server serves under /_merovingian/admin/. The table behind
// admin_routes() is the only list of them (ADR-0504): the dispatcher, the local router and the rate
// limiter's counter key all read it. There is deliberately no operation that stops the server
// (ADR-0505).
enum class AdminOperation
{
    health,
    metrics,
    media_metrics,
    audit_query,
    account_summary,
    account_action,
    review_action,
    media_quarantine,
    media_release,
    media_remove,
    registration_token_list,
    registration_token_mint,
    registration_token_revoke,
    // G3 (ADR-0887): POST /_merovingian/admin/mfa, the TOTP step-up.
    mfa_step_up,
};

} // namespace merovingian::observability
