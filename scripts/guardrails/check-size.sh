#!/usr/bin/env bash
# Run the size ratchet (check-size.py) with whichever Python 3 is on PATH.
#   check-size.sh            check
#   check-size.sh --update   shrink or remove baseline entries
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1
# shellcheck source=scripts/guardrails/common.sh
. scripts/guardrails/common.sh
py="$(gr_python)" || exit 1
exec "$py" scripts/guardrails/check-size.py "$@"
