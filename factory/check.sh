#!/usr/bin/env bash
# Usage: check.sh <track> <repo> <stage> <mode> <out>   (Linux paths)
set -u
cd "$(dirname "$0")/../reference/starfield-buildathon-2026" || exit 9
/opt/dfvenv/bin/python -m harness run --track "$1" --repo "$2" --stage "$3" --mode "$4" --out "$5"
code=$?
for f in "$5"/*.log; do [ -f "$f" ] && { echo "--- $(basename "$f")"; tail -n 15 "$f"; }; done
exit $code