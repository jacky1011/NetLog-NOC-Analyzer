#!/usr/bin/env bash
# Legacy wrapper — delegates to the repository root install.sh
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec bash "${SCRIPT_DIR}/../../install.sh" "$@"
