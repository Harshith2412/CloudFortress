"""Bounded canary/DLP scanner over the lab share directory (OpenDLP/YARA stand-in).
Detects only synthetic canary tokens; file size and count are bounded; symlinks are not followed."""
from __future__ import annotations

import re
from pathlib import Path

CANARY = re.compile(r"CFCANARY-[0-9a-f]{16}")
MAX_FILES, MAX_BYTES = 2000, 1_000_000


def scan(root: Path, authorized: list[str]) -> list[dict]:
    root = root.resolve()
    hits, n = [], 0
    for p in sorted(root.rglob("*")):
        if p.is_symlink() or not p.is_file():
            continue
        n += 1
        if n > MAX_FILES:
            break
        if p.stat().st_size > MAX_BYTES:
            continue
        rel = "/" + str(p.parent.relative_to(root))
        for m in CANARY.finditer(p.read_text(errors="ignore")):
            hits.append({"path": rel.rstrip("/.") or "/", "file": p.name, "token_suffix": m.group()[-4:],
                         "authorized": any(rel.startswith(a) for a in authorized)})
    return hits
