// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later

#include "merovingian/appservice/Registration.hpp"

#include "merovingian/appservice/AppserviceRegistration.hpp"
#include "merovingian/appservice/AppserviceRegistrationFinding.hpp"
#include "merovingian/appservice/AppserviceRegistrationParseResult.hpp"
#include "merovingian/appservice/AppserviceRegistry.hpp"
#include "merovingian/appservice/CleartextPolicy.hpp"
#include "merovingian/appservice/EventInterestFacts.hpp"
#include "merovingian/appservice/LoadRegistrationsResult.hpp"
#include "merovingian/appservice/Namespace.hpp"
#include "merovingian/appservice/SecretView.hpp"
#include "merovingian/canonicaljson/ObjectMember.hpp"
#include "merovingian/canonicaljson/ParseError.hpp"
#include "merovingian/canonicaljson/Parser.hpp"
#include "merovingian/canonicaljson/Value.hpp"
#include "merovingian/core/Error.hpp"
#include "merovingian/core/ErrorCode.hpp"
#include "merovingian/crypto/ConstantTime.hpp"
#include "merovingian/platform/FileKind.hpp"
#include "merovingian/platform/FileMetadata.hpp"
#include "merovingian/platform/FileMetadataResult.hpp"
#include "merovingian/platform/FileMetadataSupport.hpp"

#include <algorithm>
#include <memory>
#include <regex>
#include <string>
#include <utility>

namespace merovingian::appservice
{
namespace
{

    [[nodiscard]] auto object_member(canonicaljson::Object const& object, std::string_view key) noexcept
        -> canonicaljson::Value const*
    {
        auto const it = std::ranges::find_if(object, [key](canonicaljson::ObjectMember const& member) {
            return member.key == key;
        });
        return it == object.end() ? nullptr : it->value.get();
    }

    [[nodiscard]] auto as_string(canonicaljson::Value const& value) noexcept -> std::string const*
    {
        return std::get_if<std::string>(&value.storage());
    }

    [[nodiscard]] auto as_bool(canonicaljson::Value const& value) noexcept -> bool const*
    {
        return std::get_if<bool>(&value.storage());
    }

    [[nodiscard]] auto as_object(canonicaljson::Value const& value) noexcept -> canonicaljson::Object const*
    {
        return std::get_if<canonicaljson::Object>(&value.storage());
    }

    [[nodiscard]] auto as_array(canonicaljson::Value const& value) noexcept -> canonicaljson::Array const*
    {
        return std::get_if<canonicaljson::Array>(&value.storage());
    }

    [[nodiscard]] auto secret_from_string(std::string_view token) -> core::SecretBuffer
    {
        auto buffer = core::SecretBuffer{token.size()};
        std::copy(token.begin(), token.end(), buffer.bytes().begin());
        return buffer;
    }

    // Parses one `namespaces.{users,aliases,rooms}` array entry list.
    [[nodiscard]] auto parse_namespace_array(canonicaljson::Object const& namespaces_obj, std::string_view key,
                                             std::vector<Namespace>& out, std::string& parse_error) -> bool
    {
        auto const* member = object_member(namespaces_obj, key);
        if (member == nullptr)
        {
            // All three arrays are optional (absence means "none").
            return true;
        }
        auto const* array = as_array(*member);
        if (array == nullptr)
        {
            parse_error = "namespaces." + std::string{key} + " must be an array";
            return false;
        }
        for (auto const& entry : *array)
        {
            auto const* entry_obj = as_object(entry);
            if (entry_obj == nullptr)
            {
                parse_error = "namespaces." + std::string{key} + " entries must be objects";
                return false;
            }
            auto const* regex_value = object_member(*entry_obj, "regex");
            auto const* regex_str = regex_value == nullptr ? nullptr : as_string(*regex_value);
            if (regex_str == nullptr)
            {
                parse_error = "namespaces." + std::string{key} + " entry missing required 'regex' string";
                return false;
            }
            auto const* exclusive_value = object_member(*entry_obj, "exclusive");
            auto const* exclusive_bool = exclusive_value == nullptr ? nullptr : as_bool(*exclusive_value);
            if (exclusive_bool == nullptr)
            {
                parse_error = "namespaces." + std::string{key} + " entry missing required 'exclusive' boolean";
                return false;
            }
            out.push_back(Namespace{*exclusive_bool, *regex_str});
        }
        return true;
    }

} // namespace

auto namespace_matches(std::string_view pattern, std::string_view value) noexcept -> bool
{
    // ADR-0613: std::regex recurses on its input, so what reaches it is bounded.
    if (value.size() > max_namespace_match_input_bytes)
    {
        return false;
    }
    try
    {
        auto const compiled = std::regex{pattern.begin(), pattern.end(), std::regex::extended};
        // regex_match, not regex_search: the spec defines `regex` as "a POSIX
        // regular expression defining which values this namespace includes",
        // i.e. a claim over a whole identifier. An unanchored search would let
        // the spec's own example pattern `@_irc_.*` also claim
        // `@evil@_irc_bob:example.org`, so one appservice's *exclusive*
        // namespace could swallow unrelated local users and block their
        // registration.
        return std::regex_match(value.begin(), value.end(), compiled);
    }
    catch (std::regex_error const&)
    {
        // A malformed operator-supplied regex must never crash the request
        // path or be treated as "matches everything" — fail closed to "no
        // match". validate_registrations() surfaces malformed regexes as a
        // startup finding so operators notice long before this path runs.
        return false;
    }
}

namespace
{

    // Whole-identifier match against the namespace's pattern, compiled once
    // when the namespace was built (see namespace_matches for why it is
    // regex_match, not regex_search).
    [[nodiscard]] auto compiled_namespace_matches(Namespace const& ns, std::string_view value) noexcept -> bool
    {
        if (ns.compiled() == nullptr || value.size() > max_namespace_match_input_bytes)
        {
            return false;
        }
        try
        {
            return std::regex_match(value.begin(), value.end(), *ns.compiled());
        }
        catch (std::regex_error const&)
        {
            // regex_match can throw (error_complexity, error_stack): fail closed.
            return false;
        }
    }

} // namespace

auto any_namespace_matches(std::vector<Namespace> const& namespaces, std::string_view value) noexcept -> bool
{
    return std::ranges::any_of(namespaces, [value](Namespace const& ns) {
        return compiled_namespace_matches(ns, value);
    });
}

auto any_exclusive_namespace_matches(std::vector<Namespace> const& namespaces, std::string_view value) noexcept -> bool
{
    return std::ranges::any_of(namespaces, [value](Namespace const& ns) {
        return ns.exclusive && compiled_namespace_matches(ns, value);
    });
}

auto sender_user_id(AppserviceRegistration const& registration, std::string_view server_name) -> std::string
{
    return "@" + registration.sender_localpart + ":" + std::string{server_name};
}

auto appservice_owns_user(AppserviceRegistration const& registration, std::string_view server_name,
                          std::string_view user_id) noexcept -> bool
{
    // Identity assertion and ownership are only meaningful for local users.
    // A compromised appservice must not be able to assert a foreign user and
    // have the homeserver sign events as that user (AUTH-6).
    if (!user_id.ends_with(':' + std::string{server_name}))
    {
        return false;
    }
    if (sender_user_id(registration, server_name) == user_id)
    {
        return true;
    }
    return any_namespace_matches(registration.namespaces.users, user_id);
}

auto registration_interested_in_room_event(AppserviceRegistration const& registration, std::string_view server_name,
                                           EventInterestFacts const& facts) noexcept -> bool
{
    if (any_namespace_matches(registration.namespaces.rooms, facts.room_id))
    {
        return true;
    }
    if (std::ranges::any_of(facts.room_aliases, [&registration](std::string const& alias) {
            return !alias.empty() && any_namespace_matches(registration.namespaces.aliases, alias);
        }))
    {
        return true;
    }
    // appservice_owns_user is false for a user on another server, so a remote user matching a
    // users namespace never makes the appservice interested on its own.
    if (appservice_owns_user(registration, server_name, facts.sender))
    {
        return true;
    }
    if (!facts.member_event_target.empty() &&
        appservice_owns_user(registration, server_name, facts.member_event_target))
    {
        return true;
    }
    return std::ranges::any_of(facts.room_members, [&registration, server_name](std::string const& member) {
        return appservice_owns_user(registration, server_name, member);
    });
}

auto parse_registration_json(std::string_view json_text) -> AppserviceRegistrationParseResult
{
    // Every failure below returns a parse_failure value rather than throwing: a bad registration file is expected
    // input.
    auto const parsed = canonicaljson::parse_json(json_text);
    if (parsed.error != canonicaljson::ParseError::none)
    {
        return {
            std::nullopt,
            core::Error{core::ErrorCode::parse_failure, std::string{"registration file is not valid JSON: "} +
                                                            canonicaljson::parse_error_name(parsed.error)}
        };
    }
    auto const* root = as_object(parsed.value);
    if (root == nullptr)
    {
        return {
            std::nullopt, core::Error{core::ErrorCode::parse_failure, "registration file must be a JSON object"}
        };
    }

    // Spec (Application Service API, Registration): id, as_token, hs_token, sender_localpart and namespaces are
    // required.
    auto registration = AppserviceRegistration{};

    auto const* id_value = object_member(*root, "id");
    auto const* id_str = id_value == nullptr ? nullptr : as_string(*id_value);
    if (id_str == nullptr || id_str->empty())
    {
        return {
            std::nullopt, core::Error{core::ErrorCode::parse_failure, "registration missing required 'id' string"}
        };
    }
    registration.id = *id_str;

    auto const* as_token_value = object_member(*root, "as_token");
    auto const* as_token_str = as_token_value == nullptr ? nullptr : as_string(*as_token_value);
    if (as_token_str == nullptr || as_token_str->empty())
    {
        return {
            std::nullopt,
            core::Error{core::ErrorCode::parse_failure, "registration missing required 'as_token' string"}
        };
    }
    // Both tokens go straight into secret storage so they are never kept as ordinary strings.
    registration.as_token = secret_from_string(*as_token_str);

    auto const* hs_token_value = object_member(*root, "hs_token");
    auto const* hs_token_str = hs_token_value == nullptr ? nullptr : as_string(*hs_token_value);
    if (hs_token_str == nullptr || hs_token_str->empty())
    {
        return {
            std::nullopt,
            core::Error{core::ErrorCode::parse_failure, "registration missing required 'hs_token' string"}
        };
    }
    registration.hs_token = secret_from_string(*hs_token_str);

    auto const* sender_localpart_value = object_member(*root, "sender_localpart");
    auto const* sender_localpart_str = sender_localpart_value == nullptr ? nullptr : as_string(*sender_localpart_value);
    if (sender_localpart_str == nullptr || sender_localpart_str->empty())
    {
        return {
            std::nullopt,
            core::Error{core::ErrorCode::parse_failure, "registration missing required 'sender_localpart' string"}
        };
    }
    registration.sender_localpart = *sender_localpart_str;

    // `url` is required but may be JSON null ("no traffic is required").
    auto const* url_value = object_member(*root, "url");
    if (url_value == nullptr)
    {
        return {
            std::nullopt, core::Error{core::ErrorCode::parse_failure, "registration missing required 'url' field"}
        };
    }
    if (auto const* url_str = as_string(*url_value); url_str != nullptr)
    {
        registration.url = *url_str;
    }
    else if (!std::holds_alternative<std::nullptr_t>(url_value->storage()))
    {
        return {
            std::nullopt, core::Error{core::ErrorCode::parse_failure, "'url' must be a string or null"}
        };
    }

    // Each of the three namespace kinds is parsed by the same helper, which reports the first malformed entry.
    auto const* namespaces_value = object_member(*root, "namespaces");
    auto const* namespaces_obj = namespaces_value == nullptr ? nullptr : as_object(*namespaces_value);
    if (namespaces_obj == nullptr)
    {
        return {
            std::nullopt,
            core::Error{core::ErrorCode::parse_failure, "registration missing required 'namespaces' object"}
        };
    }
    auto parse_error = std::string{};
    if (!parse_namespace_array(*namespaces_obj, "users", registration.namespaces.users, parse_error) ||
        !parse_namespace_array(*namespaces_obj, "aliases", registration.namespaces.aliases, parse_error) ||
        !parse_namespace_array(*namespaces_obj, "rooms", registration.namespaces.rooms, parse_error))
    {
        return {
            std::nullopt, core::Error{core::ErrorCode::parse_failure, parse_error}
        };
    }

    // The remaining fields are optional and lenient: a missing or wrongly typed value keeps its default, and non-string
    // protocols are skipped.
    if (auto const* protocols_value = object_member(*root, "protocols"); protocols_value != nullptr)
    {
        if (auto const* protocols_array = as_array(*protocols_value); protocols_array != nullptr)
        {
            for (auto const& entry : *protocols_array)
            {
                if (auto const* protocol_str = as_string(entry); protocol_str != nullptr)
                {
                    registration.protocols.push_back(*protocol_str);
                }
            }
        }
    }
    if (auto const* rate_limited_value = object_member(*root, "rate_limited"); rate_limited_value != nullptr)
    {
        if (auto const* rate_limited_bool = as_bool(*rate_limited_value); rate_limited_bool != nullptr)
        {
            registration.rate_limited = *rate_limited_bool;
        }
    }
    if (auto const* receive_ephemeral_value = object_member(*root, "receive_ephemeral");
        receive_ephemeral_value != nullptr)
    {
        if (auto const* receive_ephemeral_bool = as_bool(*receive_ephemeral_value); receive_ephemeral_bool != nullptr)
        {
            registration.receive_ephemeral = *receive_ephemeral_bool;
        }
    }

    return {std::move(registration), core::Error{}};
}

auto check_registration_file(std::string const& path) -> core::Error
{
    // One lstat answers every question, so the file the mode was checked on is the file the size was checked on.
    auto const metadata_result = platform::read_posix_file_metadata(path);
    if (!metadata_result.metadata.has_value())
    {
        return core::Error{core::ErrorCode::io_failure,
                           "unable to inspect secret file metadata: " + metadata_result.error};
    }
    auto const& metadata = *metadata_result.metadata;
    if (metadata.kind == platform::FileKind::missing)
    {
        return {};
    }
    if (!platform::is_secure_secret_file(metadata))
    {
        return core::Error{core::ErrorCode::invalid_argument,
                           "secret file must be a regular owner-only non-executable file"};
    }
    if (metadata.size == 0U || metadata.size > max_registration_file_bytes)
    {
        return core::Error{core::ErrorCode::invalid_argument,
                           "registration file must be non-empty and at most 256 KiB: " + path};
    }
    return {};
}

auto load_registration_file(std::string_view path) -> AppserviceRegistrationParseResult
{
    // A registration file holds the appservice's as_token and hs_token, so it is a secret file like any other (CASA
    // 6.7.1, ADR-0888): opened without following a symbolic link, a regular file owned by this process's user with
    // mode 0400 and at most the YAML parser's bound, read into locked memory, and the load logged.
    auto const contents_buffer =
        platform::read_secure_secret_file("appservice.registration_files", path, max_registration_file_bytes);
    if (!contents_buffer.has_value())
    {
        return {
            std::nullopt,
            core::Error{core::ErrorCode::io_failure,
                        "appservice registration file refused: it must exist and be a regular file (not a symbolic "
                        "link) owned by the server's user with mode 0400, non-empty, at most 256 KiB, and lockable "
                        "into memory: " +
                            std::string{path}}
        };
    }
    // Parsed from the locked buffer, never first copied whole into a std::string.
    auto const contents = secret_view(*contents_buffer);
    // YAML first: that is the format the spec's example and real bridges use.
    // A JSON document is valid YAML 1.2 but is NOT in the bounded block-style
    // subset the YAML parser accepts, so fall back rather than reject a file
    // this module has always been able to read.
    auto yaml_result = parse_registration_yaml(contents);
    if (yaml_result.value.has_value())
    {
        return yaml_result;
    }
    auto json_result = parse_registration_json(contents);
    if (json_result.value.has_value())
    {
        return json_result;
    }
    // Report the YAML error: it is the documented format, so its diagnostic is
    // the one that helps an operator fix a real registration file.
    return yaml_result;
}

namespace
{
    [[nodiscard]] auto regex_is_valid(std::string_view pattern) noexcept -> bool
    {
        try
        {
            std::ignore = std::regex{pattern.begin(), pattern.end(), std::regex::extended};
            return true;
        }
        catch (std::regex_error const&)
        {
            return false;
        }
    }

    auto validate_namespace_regexes(std::vector<Namespace> const& entries, std::string_view kind,
                                    std::string_view registration_id,
                                    std::vector<AppserviceRegistrationFinding>& findings) -> void
    {
        for (auto const& entry : entries)
        {
            if (!regex_is_valid(entry.regex()))
            {
                findings.push_back({std::string{registration_id}, "invalid POSIX regular expression in namespaces." +
                                                                      std::string{kind} + ": " + entry.regex()});
            }
        }
    }

    // Reports a namespace pattern claimed by two different registrations when
    // at least one of them claims it exclusively.
    //
    // Spec v1.19: an exclusive namespace means no other user, alias or room in
    // it may be created by anyone else. Two registrations claiming the same
    // pattern — or one claiming exclusively what another also claims — is
    // unsatisfiable: whichever the registry consults first silently wins and
    // the other's exclusivity is quietly not honoured.
    //
    // Detection is deliberately conservative: it compares pattern strings, so
    // two *different* regexes that happen to match overlapping identifiers are
    // NOT reported. Deciding regex intersection in general is not something a
    // boot-time check can do, and a false "conflict" that refuses to start a
    // correct deployment would be worse than the gap. This catches the
    // realistic operator error: two bridges shipping the same pattern.
    auto report_exclusive_namespace_conflicts(std::vector<Namespace> const& first, std::vector<Namespace> const& second,
                                              std::string_view kind, std::string_view first_id,
                                              std::string_view second_id,
                                              std::vector<AppserviceRegistrationFinding>& findings) -> void
    {
        for (auto const& left : first)
        {
            for (auto const& right : second)
            {
                if (left.regex() != right.regex())
                {
                    continue;
                }
                if (!left.exclusive && !right.exclusive)
                {
                    // Two non-exclusive claims on the same pattern are legal:
                    // neither excludes the other.
                    continue;
                }
                findings.push_back({std::string{second_id}, "namespaces." + std::string{kind} + " pattern '" +
                                                                left.regex() + "' conflicts with appservice '" +
                                                                std::string{first_id} +
                                                                "', which claims it exclusively"});
            }
        }
    }

    // Reports `intruder`'s sender user falling inside `owner`'s exclusive users
    // namespace. A registration's own sender legitimately sits inside its own
    // exclusive namespace, so self-comparison is never performed by the caller.
    auto report_sender_encroachment(AppserviceRegistration const& owner, AppserviceRegistration const& intruder,
                                    std::string_view server_name, std::vector<AppserviceRegistrationFinding>& findings)
        -> void
    {
        auto const intruder_sender = sender_user_id(intruder, server_name);
        if (!any_exclusive_namespace_matches(owner.namespaces.users, intruder_sender))
        {
            return;
        }
        findings.push_back({intruder.id, "sender_localpart user '" + intruder_sender +
                                             "' falls inside the exclusive users namespace of appservice '" + owner.id +
                                             "'"});
    }

} // namespace

auto validate_registrations(std::vector<AppserviceRegistration> const& registrations, std::string_view server_name)
    -> std::vector<AppserviceRegistrationFinding>
{
    auto findings = std::vector<AppserviceRegistrationFinding>{};

    for (auto const& registration : registrations)
    {
        validate_namespace_regexes(registration.namespaces.users, "users", registration.id, findings);
        validate_namespace_regexes(registration.namespaces.aliases, "aliases", registration.id, findings);
        validate_namespace_regexes(registration.namespaces.rooms, "rooms", registration.id, findings);
    }

    // Spec v1.19: "each as_token and id MUST be unique per application
    // service ... The homeserver MUST enforce this." Checked pairwise;
    // as_token comparisons stay constant-time even though this only runs at
    // startup, so the same primitive is used everywhere a token is compared.
    for (std::size_t i = 0U; i < registrations.size(); ++i)
    {
        for (std::size_t j = i + 1U; j < registrations.size(); ++j)
        {
            if (registrations[i].id == registrations[j].id)
            {
                findings.push_back({registrations[j].id, "duplicate appservice id: " + registrations[j].id});
            }
            if (crypto::constant_time_equal_variable_length(secret_view(registrations[i].as_token),
                                                            secret_view(registrations[j].as_token)))
            {
                findings.push_back(
                    {registrations[j].id, "duplicate as_token shared with appservice '" + registrations[i].id + "'"});
            }
            report_exclusive_namespace_conflicts(registrations[i].namespaces.users, registrations[j].namespaces.users,
                                                 "users", registrations[i].id, registrations[j].id, findings);
            report_exclusive_namespace_conflicts(registrations[i].namespaces.aliases,
                                                 registrations[j].namespaces.aliases, "aliases", registrations[i].id,
                                                 registrations[j].id, findings);
            report_exclusive_namespace_conflicts(registrations[i].namespaces.rooms, registrations[j].namespaces.rooms,
                                                 "rooms", registrations[i].id, registrations[j].id, findings);

            // An appservice's sender_localpart user is a real local user it acts
            // as, created at startup, so another appservice's *exclusive* claim
            // over it is a guaranteed collision rather than a latent one. Checked
            // both ways: either registration may be the encroacher.
            if (!server_name.empty())
            {
                report_sender_encroachment(registrations[i], registrations[j], server_name, findings);
                report_sender_encroachment(registrations[j], registrations[i], server_name, findings);
            }
        }
    }

    return findings;
}

auto load_registrations(std::vector<std::string> const& paths, std::string_view server_name,
                        std::vector<std::string> const& allowed_cleartext_hosts) -> LoadRegistrationsResult
{
    auto result = LoadRegistrationsResult{};
    auto loaded = std::vector<AppserviceRegistration>{};

    for (auto const& path : paths)
    {
        auto parsed = load_registration_file(path);
        if (!parsed.value.has_value())
        {
            result.findings.push_back({path, parsed.error.message()});
            continue;
        }
        // ADR-0515: the hs_token goes to this url in every request. A null url sends nothing and is fine.
        if (parsed.value->url.has_value())
        {
            if (auto const problem = appservice_url_problem(*parsed.value->url, allowed_cleartext_hosts);
                problem.has_value())
            {
                result.findings.push_back({path, "registration url rejected: " + *problem});
                continue;
            }
        }
        loaded.push_back(std::move(*parsed.value));
    }

    auto const cross_findings = validate_registrations(loaded, server_name);
    if (!cross_findings.empty())
    {
        // Duplicate id/as_token makes routing ambiguous — fail closed for
        // the WHOLE set rather than guessing which registration "wins".
        for (auto const& finding : cross_findings)
        {
            result.findings.push_back(finding);
        }
        result.registry = AppserviceRegistry{};
        return result;
    }

    result.registry = AppserviceRegistry{std::move(loaded)};
    return result;
}

} // namespace merovingian::appservice
