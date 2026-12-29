#!/usr/bin/env bash
# Run the ADR coverage gate and every ADR test (docs/guardrails/testing.md).
#   adr-tests.sh            all of them
#   adr-tests.sh 0004       only the coverage gate + TestADR0004
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1

only="${1:-}"
pattern='^TestADR'
[ -z "$only" ] || pattern="^(TestADRCoverage|TestADR$only)\$"
# -count=1: always re-run; the tests read files that go test's cache does not track.
if go test -count=1 -run "$pattern" ./tests/adr/; then
  echo "adr-tests: PASS"
else
  echo "adr-tests: FAIL"
  exit 1
fi
