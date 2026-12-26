#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $# == 1 && $1 == --development ]] || { echo "Usage : bash start-local.sh --development"; exit 2; }
[[ -x .venv/bin/python ]] || { echo "Environnement backend/.venv absent"; exit 1; }
source .venv/bin/activate
export CLOUDSENTINEL_PROFILE=development CLOUDSENTINEL_DOCS=true
exec .venv/bin/python -B start_local.py --development
