#!/usr/bin/env bash
# Install pinned dependencies and create local simulation operator accounts. Prints generated passwords ONCE.
set -euo pipefail
cd "$(dirname "$0")/.."
PIP_FLAGS=${PIP_FLAGS:-}
python3 -m pip install $PIP_FLAGS -r requirements.lock
mkdir -p lab/runtime && chmod 700 lab/runtime
if [[ -f lab/runtime/.operators.json ]]; then echo "operators already bootstrapped (delete lab/runtime/.operators.json to regenerate)"; exit 0; fi
PYTHONPATH=backend python3 - <<'PY'
from pathlib import Path
from app.auth.core import bootstrap_operators
pw = bootstrap_operators(Path("lab/runtime/.operators.json"))
print("Simulation operator credentials (shown once; stored only as scrypt hashes):")
for u, p in pw.items():
    print(f"  {u:14} {p}")
PY
