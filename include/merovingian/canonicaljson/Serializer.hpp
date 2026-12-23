// SPDX-FileCopyrightText: 2026 James Chapman
// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include "merovingian/canonicaljson/CanonicalJsonError.hpp"
#include "merovingian/canonicaljson/SerializeResult.hpp"
#include "merovingian/canonicaljson/Value.hpp"

#include <string_view>
#include <vector>

namespace merovingian::canonicaljson
{

[[nodiscard]] auto canonical_json_error_name(CanonicalJsonError error) noexcept -> char const*;
[[nodiscard]] auto string_is_valid_for_json(std::string_view value) noexcept -> bool;
// Not noexcept: the O(n) duplicate check allocates a hash set, so it can throw
// std::bad_alloc on a wide enough object. Marking it noexcept would turn that
// into std::terminate -- killing the homeserver under memory pressure instead
// of failing the one request -- and src/AGENTS.md only permits noexcept on
// functions that genuinely cannot throw.
[[nodiscard]] auto object_has_duplicate_keys(Object const& object) -> bool;
// General-purpose canonical serialization. Floats are permitted (and
// serialized with a correct, shortest round-tripping representation) because
// this is also used for ordinary, never-signed JSON responses that
// legitimately contain floats (e.g. the m.tag `order` field, account data).
// A tree holding a SerializedJson fails with serialized_json_not_allowed: its
// text is not canonicalised, and this output is also stored and compared.
[[nodiscard]] auto serialize_canonical(Value const& value) -> SerializeResult;
// Signing/hashing-path serialization. Identical to serialize_canonical
// except a Value tree containing any double fails closed with
// CanonicalJsonError::float_not_allowed instead of being serialized —
// canonical JSON MUST NOT contain floats in signed/hashed data
// (docs/matrix-v1.19-spec/appendices.md#canonical-json). Use this from
// EventSigner.cpp, EventId.cpp, and any other code producing bytes that
// will be hashed or Ed25519-signed.
[[nodiscard]] auto serialize_canonical_strict(Value const& value) -> SerializeResult;
// The body of a response, and nothing else. Identical to serialize_canonical,
// except that a SerializedJson is written out byte for byte. The result is
// valid JSON but not canonical, so it must never be hashed or signed.
[[nodiscard]] auto serialize_response(Value const& value) -> SerializeResult;

} // namespace merovingian::canonicaljson
