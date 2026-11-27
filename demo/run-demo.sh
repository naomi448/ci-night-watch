#!/bin/sh
# One-command unattended demo: PYTHONPATH is set for the src/ layout.
# Usage: ./demo/run-demo.sh [breakage-1|breakage-2|breakage-3]
set -e
cd "$(dirname "$0")/.."
PYTHONPATH=src exec python3 -m nightwatch demo --case "${1:-breakage-1}"
