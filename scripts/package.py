#!/usr/bin/env python3
"""Build ../CloudFortress_Complete.zip (single CloudFortress/ root), PACKAGE_MANIFEST.json (SHA-256 per file, excluding itself),
an archive .sha256 file; then test integrity, scan for forbidden content, extract to a temp dir and run a smoke test."""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT.parent / "CloudFortress_Complete.zip"
EXCL_DIRS = {".git", "__pycache__", ".venv", "node_modules", ".pytest_cache", ".ruff_cache", ".terraform", ".secrets", "runtime", "store",
             "demo", "scenarios_tmp"}
EXCL_FILES = re.compile(r"(\.db|\.pyc|\.zip|\.env|\.tfstate.*|\.coverage|\.operators\.json|\.sim_signing_key|\.kek|\.key|kv\.enc)$")
FORBIDDEN_CONTENT = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----|AKIA[0-9A-Z]{16}|lab-pw-[a-z0-9-]+-[0-9a-f]{6}")


def included(p: Path) -> bool:
    rel = p.relative_to(ROOT)
    parts = set(rel.parts[:-1])
    if parts & EXCL_DIRS and not (rel.parts[0] == "evidence" and "runs" in rel.parts and not parts & {"__pycache__"}):
        return False
    if rel.parts[0] == "evidence" and (len(rel.parts) < 2 or rel.parts[1] != "runs"):
        return False
    return p.is_file() and not EXCL_FILES.search(p.name)


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def main() -> int:
    files = sorted(p for p in ROOT.rglob("*") if included(p))
    allow = {"backend/tests/test_evidence_lab.py", "backend/app/policies/evaluators.py", "scripts/secret_scan.py", "scripts/package.py",
             "scripts/evidence.py", "backend/app/evidence/store.py"}
    bad = [str(p.relative_to(ROOT)) for p in files if FORBIDDEN_CONTENT.search(p.read_bytes()) and str(p.relative_to(ROOT)) not in allow]
    if bad:
        print("FORBIDDEN CONTENT:", bad)
        return 1
    manifest = {"name": "CloudFortress", "files": [{"path": str(p.relative_to(ROOT)), "sha256": sha(p.read_bytes()), "bytes": p.stat().st_size} for p in files],
                "note": "PACKAGE_MANIFEST.json does not list its own digest (self-reference); the archive digest is in CloudFortress_Complete.zip.sha256."}
    mbytes = json.dumps(manifest, indent=1).encode()
    if OUT.exists():
        OUT.unlink()
    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for p in files:
            z.write(p, f"CloudFortress/{p.relative_to(ROOT)}")
        z.writestr("CloudFortress/PACKAGE_MANIFEST.json", mbytes)
    digest = sha(OUT.read_bytes())
    (OUT.parent / (OUT.name + ".sha256")).write_text(f"{digest}  {OUT.name}\n")
    # integrity
    with zipfile.ZipFile(OUT) as z:
        assert z.testzip() is None, "corrupt member"
        names = z.namelist()
        assert all(n.startswith("CloudFortress/") for n in names), "multiple roots"
        assert not any(EXCL_FILES.search(n) for n in names), "excluded file packaged"
        with tempfile.TemporaryDirectory() as td:
            z.extractall(td)
            ex = Path(td) / "CloudFortress"
            m = json.loads((ex / "PACKAGE_MANIFEST.json").read_text())
            mism = [f["path"] for f in m["files"] if sha((ex / f["path"]).read_bytes()) != f["sha256"]]
            assert not mism, f"manifest mismatch {mism[:5]}"
            env = {**os.environ, "PYTHONPATH": str(ex / "backend")}
            smoke = [
                ("demo", [sys.executable, "scripts/demo.py", "--out", f"{td}/smoke-demo"]),
                ("unit+security tests", [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "backend/tests/test_controls.py",
                                         "backend/tests/test_api_security.py", "backend/tests/test_auth.py"]),
                ("lint", ["ruff", "check", "."]),
            ]
            results = {}
            for name, cmd in smoke:
                r = subprocess.run(cmd, cwd=ex, env=env, capture_output=True, text=True, timeout=280)
                results[name] = {"exit": r.returncode, "tail": (r.stdout + r.stderr).strip().splitlines()[-1:]}
    report = {"zip": str(OUT), "sha256": digest, "files": len(files) + 1, "bytes": OUT.stat().st_size, "integrity": "ok", "manifest_verified": True,
              "smoke": results}
    print(json.dumps(report, indent=1))
    (ROOT.parent / "CloudFortress_package_check.json").write_text(json.dumps(report, indent=1))
    return 0 if all(v["exit"] == 0 for v in results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
