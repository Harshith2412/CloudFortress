#!/usr/bin/env python3
"""Repository secret scan (gitleaks-style regexes). Fails on any unallowlisted hit. Allowlist entries need a reason."""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES = {"private_key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "aws_key": r"AKIA[0-9A-Z]{16}",
         "generic_assignment": r"(?i)(password|secret|token|api_key)\s*[:=]\s*['\"][A-Za-z0-9_\-]{12,}['\"]",
         "github_token": r"ghp_[A-Za-z0-9]{36}", "slack_token": r"xox[baprs]-[A-Za-z0-9-]{10,}"}
ALLOW = {  # path -> reason
    "backend/tests/test_evidence_lab.py": "redaction test uses a PEM header marker string, not a key",
    "backend/app/policies/evaluators.py": "detection regex definitions",
    "scripts/secret_scan.py": "rule definitions",
}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "runtime", "runs", "store"}


def main() -> int:
    hits = []
    for p in ROOT.rglob("*"):
        if not p.is_file() or set(p.relative_to(ROOT).parts) & SKIP_DIRS or p.suffix in (".png", ".zip", ".db", ".enc"):
            continue
        rel = str(p.relative_to(ROOT))
        try:
            text = p.read_text(errors="ignore")
        except OSError:
            continue
        for name, rx in RULES.items():
            for m in re.finditer(rx, text):
                if rel in ALLOW:
                    continue
                hits.append(f"{rel}:{text[:m.start()].count(chr(10)) + 1} {name}")
    for h in hits:
        print("SECRET?", h)
    print(f"secret scan: {len(hits)} unallowlisted hit(s); allowlist={len(ALLOW)} entries")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
