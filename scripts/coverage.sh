#!/usr/bin/env bash
# Runs the tests with the race detector and fails when a package's statement
# coverage, earned by its own tests, is under the floor.
#
#   scripts/coverage.sh [floor]    (default 95)
#
# A package without tests fails too: it would otherwise pass by not being
# measured. The module root is exempt: it holds only the main that calls
# cmd/sshca.
set -euo pipefail

floor=${1:-95}

if ! out=$(go test -race -covermode=atomic -coverprofile=coverage.txt ./... 2>&1); then
  echo "$out"
  exit 1
fi
echo "$out"

echo "$out" | awk -v floor="$floor" -v root="$(go list -m)" '
  $1 == root || $2 == root { next }
  /\[no test files\]/ || /^[ \t]/ {
    for (i = 1; i <= NF; i++) if ($i ~ /\//) { printf "FAIL %s has no tests\n", $i; break }
    bad = 1
    next
  }
  $1 == "ok" {
    pct = ""
    for (i = 1; i < NF; i++) if ($i == "coverage:") pct = $(i + 1)
    if (pct == "[no") next
    sub(/%/, "", pct)
    if (pct == "") {
      printf "FAIL %s reports no coverage\n", $2
      bad = 1
    } else if (pct + 0 < floor + 0) {
      printf "FAIL %s is at %s%%, under the %s%% floor\n", $2, pct, floor
      bad = 1
    }
  }
  END { exit bad }
'
