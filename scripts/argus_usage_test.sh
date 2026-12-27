#!/usr/bin/env bash
# Help text is deliberately tested without invoking a stack command.
set -euo pipefail
cd "$(dirname "$0")/.."

fail() { echo "FAIL: $*" >&2; exit 1; }

# Isolate language selection from the developer's shell and installation.
help_output() {
  local output rc=0
  output="$(env -i PATH="$PATH" "$@" bash scripts/argus)" || rc=$?
  [ "$rc" -eq 2 ] || fail "expected usage exit 2, got $rc"
  printf '%s\n' "$output"
}

check_locale() {
  local name="$1" expected="$2" actual
  shift 2
  actual="$(help_output "$@")"
  grep -Fq "$expected" <<<"$actual" || fail "$name: wrong language"
  echo "ok   $name"
}

en="wrapper for the stack"
ru="обёртка над стеком"
check_locale default "$en"
check_locale C "$en" LANG=C
check_locale Russian "$ru" LANG=ru_RU.UTF-8
check_locale English_override "$en" LANG=ru_RU.UTF-8 ARGUS_LANG=en
check_locale Russian_override "$ru" LANG=C ARGUS_LANG=ru
check_locale LC_ALL_precedence "$en" LANG=ru_RU.UTF-8 LC_ALL=C
check_locale LC_MESSAGES_precedence "$ru" LANG=C LC_MESSAGES=ru_RU.UTF-8

# Compare complete command signatures (including flags) and ensure all eight
# documented commands remain present, not merely the same incomplete subset.
commands() { sed -n '/^#   argus /{s/[[:blank:]]*→.*$//;s/[[:blank:]]*$//;p;}'; }
en_commands="$(help_output LANG=C | commands)"
ru_commands="$(help_output LANG=ru_RU.UTF-8 | commands)"
expected_commands='#   argus init [--analyst PROFILE] [--with-wazuh|--without-wazuh] [--no-up] [--adopt]
#   argus quickstart
#   argus rules test [--replay FILE [--decisions|--summary]]
#   argus rules list
#   argus rules sigma [core|core+|core++|all]
#   argus replay FILE.ndjson
#   argus status
#   argus upgrade vX.Y.Z [--yes] [--adopt]'
[ "$en_commands" = "$expected_commands" ] || fail "English command signatures changed"
[ "$ru_commands" = "$expected_commands" ] || fail "Russian command signatures changed"
echo "ok   command_parity"

echo "PASS argus usage"
