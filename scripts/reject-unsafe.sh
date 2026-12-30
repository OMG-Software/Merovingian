#!/usr/bin/env bash
set -euo pipefail

ROOTS=(include src tests)

# Every rule below that uses Perl-compatible regular expressions runs through
# "$PCRE_GREP". The BSD greps (NetBSD, FreeBSD, OpenBSD) have no -P: each such
# grep exits 2, which the rules read as "no match", so on those hosts the gate
# passed without checking anything. Use GNU grep, installed as ggrep on the BSDs,
# and refuse to run when neither grep nor ggrep has -P.
PCRE_GREP=""
for candidate in grep ggrep; do
  if command -v "$candidate" >/dev/null 2>&1 && printf 'x\n' | "$candidate" -qP 'x' 2>/dev/null; then
    PCRE_GREP="$candidate"
    break
  fi
done
if [ -z "$PCRE_GREP" ]; then
  echo "reject-unsafe.sh needs a grep with -P (Perl regular expressions) and found none:" \
    "install GNU grep (the ggrep package on the BSDs). Refusing to pass without checking." >&2
  exit 2
fi

# Only scan C and C++ source files. Other files in the tree (Python test
# scripts, embedded JavaScript, SQL migrations, shell scripts) legitimately
# use keywords like "new", "delete", "free", and "malloc" in non-C++ contexts
# and must not be flagged by this gate.
CPP_INCLUDES=(
  --include='*.cpp'
  --include='*.hpp'
  --include='*.h'
  --include='*.cc'
  --include='*.c'
)

reject_pattern() {
  local pattern="$1"
  local description="$2"

  if "$PCRE_GREP" -R --line-number --perl-regexp "${CPP_INCLUDES[@]}" "$pattern" "${ROOTS[@]}"; then
    echo "Rejected pattern detected: ${description}"
    exit 1
  fi
}

reject_pattern '(^|[=(:,{]\s*|return\s+)new\s+[A-Za-z_:]' 'naked new'
reject_pattern '(^|[;{]\s*)delete\s+[A-Za-z_]' 'naked delete'
reject_pattern '\bmalloc\s*\(' 'malloc'
reject_pattern '\bcalloc\s*\(' 'calloc'
reject_pattern '\brealloc\s*\(' 'realloc'
reject_pattern '\bfree\s*\(' 'free'
# Void-cast discards are banned (AGENTS.md: use std::ignore). GCC, unlike clang,
# does not let a void cast silence warn_unused_result, so a cast that builds on
# clang failed the GCC coverage job under -Werror (ADR-0217). Write
# `std::ignore = expr;` instead, which silences both compilers.
#
# Two forms: static_cast<void>(...) and a C-style (void) cast. The C-style
# pattern needs the character before "(void)" not to be part of a name, ")" or
# ">", so empty parameter lists (`int f(void)`, `void (*p)(void)`) and function
# types (`std::function<void(int)>`) are not casts. The line is read up to the
# match a token at a time: a whole raw literal R"tag(...)tag" (any u8/u/U/L
# prefix is read as ordinary characters first), a whole "..." or '...' literal
# (escapes included) is stepped over, so a "//" inside one (a URL) does not hide
# a later cast and a cast spelled inside a string is not flagged; a "//" outside
# a literal starts a comment, which ends the search. (\x27 is the single quote.)
# A raw literal that spans lines (tests/integration has some) cannot be read whole
# by a line-based grep: its opening line is not searched past the R", and its
# later lines are read as code, so a cast spelled inside one would be flagged
# (none is today). C++ files only: C has no std::ignore, and the one C source
# (yyjson_adapter.c) is outside this rule.
VOID_CAST_HITS=$("$PCRE_GREP" -Rn --perl-regexp \
  --include='*.cpp' --include='*.hpp' --include='*.cc' \
  '^(?:R"([^()\\\s]{0,16})\(.*?\)\1"|"(?:[^"\\]|\\.)*"|\x27(?:[^\x27\\]|\\.)*\x27|(?!R")(?!//)[^"\x27])*?(static_cast\s*<\s*void\s*>|(?<![\w)>\]])\(\s*void\s*\)(?=\s*[\w:(*&!~"]))' \
  "${ROOTS[@]}" || true)
if [ -n "$VOID_CAST_HITS" ]; then
  printf '%s\n' "$VOID_CAST_HITS"
  echo "Rejected pattern detected: void cast (write 'std::ignore = expr;' instead, per AGENTS.md)"
  exit 1
fi

# A bare string literal as the value of a constrained algorithm that compares
# elements with it (ADR-0870). std::ranges::find and its kin require
# std::equality_comparable_with<element, value>, which in turn needs the value type
# to compare with itself; for "literal" that type is a char array, and C++26 removed
# array == array (P2865). GCC 16 in -std=c++26 therefore refuses
#   std::ranges::find(names, "x")
# while clang and older GCC accept it, so the call built on every pull request job
# and broke only the Fedora RPM package build on main. Pass a typed value instead:
# "x"sv, "x"s or std::string_view{"x"}.
#
# The literal may sit on the line after the range (the formatter wraps long calls),
# so each file is read whole (-z) and only its name is printed. The file is read a
# token at a time from its start: a // or /* */ comment, a '...' character literal
# and a "..." or R"tag(...)tag" string literal (any u8/u/U/L prefix) are each
# stepped over whole, so a call written inside one is not code; any other character
# is stepped over one at a time unless a banned call starts there. Every token is
# atomic and the walk possessive, so the engine never backtracks into a literal to
# find a call inside it. The value is the second argument (range overload) or the
# third (iterator and sentinel overload), and is read as the whole run of adjacent
# literals the compiler joins, so "long" "name"sv is one suffixed, accepted value.
# A ' that starts no character literal (a digit separator) is an ordinary character.
# The walk runs once over each file: GNU grep checked a 5.5 MB file (four times the
# largest source, ClientServerRuntime.cpp) and hit PCRE's backtracking limit near
# 11 MB, which exits 2 and fails the gate below rather than passing it.
RL_PLAIN='(?:u8|[uUL])?"(?:[^"\\\n]|\\.)*"'
RL_RAW='(?:u8|[uUL])?R"([^()\\\s"]{0,16})\((?s:.*?)\)\g{-1}"'
RL_LITERAL="(?:${RL_RAW}|${RL_PLAIN})"
RL_ARGUMENT="(?:[^(),\"]|${RL_LITERAL}|\\((?:[^()\"]|${RL_LITERAL}|\\((?:[^()\"]|${RL_LITERAL})*\\))*\\))+"
RL_CALL="std::ranges::(?:find_last|find|count|contains|remove)\\s*\\(\\s*${RL_ARGUMENT}(?:,\\s*${RL_ARGUMENT})?,\\s*${RL_LITERAL}(?:\\s*+${RL_LITERAL})*+(?![A-Za-z_])"
RL_TOKEN="(?>${RL_LITERAL}|\\x27(?:[^\\x27\\\\\\n]|\\\\.)+\\x27|//[^\\n]*|/\\*(?s:.*?)\\*/|(?!${RL_CALL})(?s:.))"
set +e
RANGES_LITERAL_HITS=$("$PCRE_GREP" -RlzP "${CPP_INCLUDES[@]}" "\\A${RL_TOKEN}*+${RL_CALL}" "${ROOTS[@]}")
RANGES_LITERAL_STATUS=$?
set -e
if [ "$RANGES_LITERAL_STATUS" -gt 1 ]; then
  # 2 is an error, such as a PCRE resource limit on a large file: fail closed.
  echo "reject-unsafe.sh could not check std::ranges values (grep exit $RANGES_LITERAL_STATUS). Refusing to pass without checking." >&2
  exit 2
fi
if [ -n "$RANGES_LITERAL_HITS" ]; then
  printf '%s\n' "$RANGES_LITERAL_HITS"
  echo "Rejected pattern detected: string literal as a std::ranges algorithm's value (GCC 16 refuses it under C++26; write \"x\"sv or std::string_view{\"x\"}, per ADR-0870)"
  exit 1
fi

# Ranges algorithms and views that GCC 12's libstdc++ lacks (ADR-0992). NetBSD 11 builds against that library, and no
# pull request job does, so such a call merged unnoticed and broke main. Write std::ranges::find(range, value) !=
# range.end(), std::ranges::any_of, or an index loop. Runs after the rule above, whose message is the more precise one
# for a call that breaks both. A line that is one whole comment, // or /* */, may name them. A line inside a longer
# block comment may not: a filter for its leading * would also pass code such as *found = std::ranges::contains(a, b).
RANGES_LATE_ALGORITHMS='contains|contains_subrange|starts_with|ends_with|find_last|find_last_if|find_last_if_not|fold_left|fold_left_first|fold_left_with_iter|fold_left_first_with_iter|fold_right|fold_right_last|shift_left|shift_right|iota|to'
RANGES_LATE_VIEWS='zip|zip_transform|enumerate|adjacent|adjacent_transform|pairwise|pairwise_transform|chunk|chunk_by|slide|stride|cartesian_product|join_with|as_const|as_rvalue|repeat|concat|cache_latest'
set +e
RANGES_LATE_HITS=$("$PCRE_GREP" -Rn --perl-regexp "${CPP_INCLUDES[@]}" \
  "std::ranges::(${RANGES_LATE_ALGORITHMS})\\b|std::(ranges::)?views::(${RANGES_LATE_VIEWS})\\b" "${ROOTS[@]}")
RANGES_LATE_STATUS=$?
set -e
if [ "$RANGES_LATE_STATUS" -gt 1 ]; then
  echo "reject-unsafe.sh could not check late ranges features (grep exit $RANGES_LATE_STATUS). Refusing to pass without checking." >&2
  exit 2
fi
RANGES_LATE_HITS=$(printf '%s\n' "$RANGES_LATE_HITS" \
  | grep -vE '^[^:]*:[0-9]+:[[:space:]]*(//|/\*([^*]|\*+[^*/])*\*+/[[:space:]]*$)' || true)
if [ -n "$RANGES_LATE_HITS" ]; then
  printf '%s\n' "$RANGES_LATE_HITS"
  echo "Rejected pattern detected: ranges feature that NetBSD's standard library lacks (write std::ranges::find(...) != end(), std::ranges::any_of or a loop, per ADR-0992)"
  exit 1
fi

# std::shared_ptr is allowed only with an explicit per-line annotation.
# Add "// SHARED_PTR: reviewed — <reason>" on the same line to exempt.
SHARED_PTR_HITS=$("$PCRE_GREP" -Rn --perl-regexp "${CPP_INCLUDES[@]}" 'std::shared_ptr' "${ROOTS[@]}" \
  | grep -v 'SHARED_PTR: reviewed' || true)
if [ -n "$SHARED_PTR_HITS" ]; then
  printf '%s\n' "$SHARED_PTR_HITS"
  echo "Rejected pattern detected: shared_ptr requires explicit review (add '// SHARED_PTR: reviewed — <reason>')"
  exit 1
fi

# Manual lock release requires an explicit per-line annotation.
#
# 0.12.5 audit, finding 14: fourteen endpoints in ClientServerRuntime.cpp released the
# runtime mutex by hand around a blocking outbound call and re-took it
# afterwards. Every one is now a homeserver::RuntimeLockRelease scope, which
# restores the guard on the exceptional path as well as the normal one, and
# which drops every recursion level the thread holds rather than only the one
# guard it was handed. This gate is what stops the pattern coming back: a
# reviewer has to look at each new manual release and say why RAII does not fit.
#
# The pattern matches `->unlock()` as well as `.unlock()`. It did not before
# 0.12.6, so a release through a pointer or an iterator slipped past unseen.
#
# There is no file-level exemption. The primitives that implement the release
# scope cannot be written in terms of themselves, so each of their own unlock
# calls carries the same per-line annotation every other site would need. That
# keeps any unrelated manual release added to those files visible to this gate.
#
# Add "// LOCK_RELEASE: reviewed — <reason>" on the same line to exempt.
LOCK_RELEASE_HITS=$("$PCRE_GREP" -Rn --perl-regexp "${CPP_INCLUDES[@]}" '(\.|->)unlock\s*\(\s*\)' include src \
  | grep -v 'LOCK_RELEASE: reviewed' \
  | grep -vE '^[^:]*:[0-9]+:[[:space:]]*//' || true)
if [ -n "$LOCK_RELEASE_HITS" ]; then
  printf '%s\n' "$LOCK_RELEASE_HITS"
  echo "Rejected pattern detected: manual lock release requires explicit review (prefer homeserver::RuntimeLockRelease; otherwise add '// LOCK_RELEASE: reviewed — <reason>')"
  exit 1
fi

# NOTE: the comment-exclusion filter below must account for the "path:line:"
# prefix that `grep --line-number` adds to every hit. A bare '^[[:space:]]*//'
# never matches after that prefix, so it excluded nothing and the gate flagged
# pure comments that merely NAMED a libsodium symbol.
#
# Crypto-boundary rule (src/crypto/AGENTS.md): only src/crypto/, src/events/,
# src/auth/, and src/core/SecretBuffer.cpp (memory locking/zeroing) may call
# libsodium functions directly.  Anything else must route through crypto/ or
# auth/ wrappers.
SODIUM_HITS=$("$PCRE_GREP" -R --line-number --extended-regexp \
  --include='*.cpp' --include='*.hpp' --include='*.h' --include='*.cc' --include='*.c' \
  '\b(sodium_|randombytes_|crypto_(generichash|pwhash|sign|secretbox|aead|kx|scalarmult|box|hash|core|verify|onetimeauth|shorthash|auth|kdf|secretstream|stream))([A-Za-z0-9_]*)[[:space:]]*\(' \
  include src \
  | grep -vE '^(src/crypto/|src/events/|src/auth/|src/core/SecretBuffer\.cpp|include/merovingian/crypto/|include/merovingian/events/|include/merovingian/auth/)' \
  | grep -vE '^[^:]*:[0-9]+:[[:space:]]*//' \
  || true)
if [ -n "$SODIUM_HITS" ]; then
  printf '%s\n' "$SODIUM_HITS"
  echo "Rejected pattern detected: direct libsodium call outside src/crypto/, src/events/, src/auth/, or src/core/SecretBuffer.cpp"
  exit 1
fi

SODIUM_INCLUDES=$("$PCRE_GREP" -R --line-number --extended-regexp \
  --include='*.cpp' --include='*.hpp' --include='*.h' --include='*.cc' --include='*.c' \
  '#include[[:space:]]+(<sodium\.h>|"sodium\.h")' \
  include src \
  | grep -vE '^(src/crypto/|src/events/|src/auth/|src/core/SecretBuffer\.cpp|include/merovingian/crypto/|include/merovingian/events/|include/merovingian/auth/)' \
  || true)
if [ -n "$SODIUM_INCLUDES" ]; then
  printf '%s\n' "$SODIUM_INCLUDES"
  echo "Rejected pattern detected: <sodium.h> included outside src/crypto/, src/events/, src/auth/, or src/core/SecretBuffer.cpp"
  exit 1
fi
