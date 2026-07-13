#!/bin/bash
set -euo pipefail
PATH=/usr/bin:/bin
LC_ALL=C

root=$(cd "$(dirname "$0")/.." && pwd)
checker=$root/scripts/check-coverage.sh
fixtures=$root/scripts/testdata/coverage

if "$checker" --func-report "$fixtures/below.func.txt"; then
    echo 'coverage boundary: threshold-0.1 unexpectedly passed' >&2
    exit 1
fi
"$checker" --func-report "$fixtures/exact.func.txt"
"$checker" --func-report "$fixtures/above.func.txt"

malformed=$(mktemp)
cleanup() {
    rm -f -- "$malformed"
}
trap cleanup EXIT INT TERM
printf '%s\n' 'not a cover report' >"$malformed"
if "$checker" --func-report "$malformed"; then
    echo 'coverage boundary: malformed report unexpectedly passed' >&2
    exit 1
fi

echo 'coverage parser fixtures passed'
