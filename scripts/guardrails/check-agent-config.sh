#!/usr/bin/env bash
# Run the vendored agent-config checker (docs/guardrails/agent-config.md) on this repo.
# agent-config-check.py is a byte-identical copy of the maintainers' shared checker: do not edit it here.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1
# shellcheck source=scripts/guardrails/common.sh
. scripts/guardrails/common.sh
py="$(gr_python)" || exit 1
exec "$py" scripts/guardrails/agent-config-check.py .
