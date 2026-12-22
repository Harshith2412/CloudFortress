#!/usr/bin/env bash
# Removes only CloudFortress-owned runtime paths inside this repository. Never touches other containers, networks or files.
set -euo pipefail
cd "$(dirname "$0")/.."
for p in lab/runtime cloudfortress.db evidence/store evidence/demo evidence/scenarios evidence/ui evidence/metrics.json; do
  if [[ -e "$p" ]]; then rm -rf -- "./$p"; echo "removed ./$p"; fi
done
echo "kept: evidence/runs (recorded evidence). Containers: run 'make local-down' separately if used."
