#!/usr/bin/env python3
"""Evidence pipeline. Creates/continues evidence/runs/<UTC timestamp>/ and records every command, exit code and redacted log.
Usage:  python3 scripts/evidence.py [--run-dir DIR] [--steps a,b,...]   (default: all steps)
Steps are resumable so the pipeline can be run in pieces on time-limited hosts."""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable
REDACT = [re.compile(p) for p in (r"(?i)password\s*[=:]\s*\S+", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
                                  r"(?i)bearer\s+[A-Za-z0-9._\-]{20,}", r"lab-pw-[A-Za-z0-9_.\-]+")]

STEPS = {
    "lint": [["ruff", "check", "."]],
    "secret_scan": [[PY, "scripts/secret_scan.py"]],
    "bandit": [["bandit", "-q", "-r", "backend/app", "cli", "-f", "json", "-o", "{run}/security/bandit.json", "--exit-zero"]],
    "bandit_gate": [["bandit", "-q", "-r", "backend/app", "cli", "-ll"]],  # gate: medium+ severity; lows triaged in docs/security
    "pip_audit": [["pip-audit", "-r", "requirements.lock", "--progress-spinner", "off", "-f", "json", "-o", "{run}/security/pip_audit.json"]],
    "tests": [[PY, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--junitxml={run}/tests/junit.xml", "--cov",
               "--cov-report=json:{run}/tests/coverage.json", "--cov-report=term"]],
    "scenarios": [[PY, "lab/scenarios/run_scenarios.py", "--out", "{run}/scenarios"]],
    "demo": [[PY, "scripts/demo.py", "--out", "{run}/demo"]],
    "measure": [[PY, "scripts/measure.py", "--out", "{run}/metrics/metrics.json"]],
    "ui": [[PY, "scripts/ui_check.py", "{run}/ui"]],
    "resources": [[PY, "scripts/measure_resources.py", "{run}/metrics/resource_usage.json"]],
    "compliance": [[PY, "scripts/export_compliance.py", "{run}/compliance"]],
    "openapi": [[PY, "-c", "import json,sys;sys.path.insert(0,'backend');from app.api.app import create_app;from app.config import Settings;"
                 "import tempfile;t=tempfile.mkdtemp();a=create_app(Settings(database_url=f'sqlite:///{t}/x.db',lab_runtime_dir=t,evidence_dir=t,"
                 "sim_signing_key='x'*40));open('{run}/api/openapi.json','w').write(json.dumps(a.openapi(),indent=1))"]],
}
ORDER = ["lint", "secret_scan", "bandit", "bandit_gate", "pip_audit", "tests", "scenarios", "demo", "measure", "resources", "ui", "compliance", "openapi", "finalize"]


def redact(t: str) -> str:
    for p in REDACT:
        t = p.sub("[REDACTED]", t)
    return t


def sha(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 16), b""):
            h.update(b)
    return h.hexdigest()


def metadata(run: Path):
    def v(cmd):
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout.strip().splitlines()[0]
        except Exception as e:
            return f"unavailable ({type(e).__name__})"
    tree = hashlib.sha256()
    for p in sorted(ROOT.rglob("*")):
        rel = p.relative_to(ROOT)
        if p.is_file() and not ({"evidence", "__pycache__", "runtime", ".git"} & set(rel.parts)) and p.suffix not in (".db", ".zip"):
            tree.update(str(rel).encode() + sha(p).encode())
    import importlib.metadata as im
    pk = {n: im.version(n) for n in ("fastapi", "starlette", "uvicorn", "sqlalchemy", "pydantic", "alembic", "PyJWT", "cryptography", "pytest")}
    return {"started_utc": dt.datetime.now(dt.timezone.utc).isoformat(), "working_tree_sha256": tree.hexdigest(),
            "git_commit": None, "git_note": "no git repository in build workspace; working_tree_sha256 identifies the source",
            "host": {"arch": platform.machine(), "os": platform.platform(), "python": platform.python_version(), "cpus": os.cpu_count(),
                     "timezone": time.tzname[0]},
            "profile": "simulation", "sim_seed_version": "2026.12.1", "python_packages": pk,
            "tools": {"openssl": v(["openssl", "version"]), "node": v(["node", "--version"]), "docker": v(["docker", "--version"]),
                      "ansible": v(["ansible", "--version"]), "tofu": v(["tofu", "version"]), "nft": v(["nft", "--version"])}}


def finalize(run: Path):
    # copy reference artifacts
    (run / "inventory").mkdir(exist_ok=True)
    for src, dst in [("integrations/manifest.yaml", "integrations_manifest.yaml"), ("security/controls/catalog.yaml", "control_catalog.yaml")]:
        shutil.copy(ROOT / src, run / dst)
    demo = run / "demo"
    if demo.exists():
        shutil.copy(demo / "00_inventory.json", run / "inventory" / "asset_inventory.json")
    files = sorted(p for p in run.rglob("*") if p.is_file() and p.name not in ("SHA256SUMS", "hash_manifest.json"))
    manifest = [{"path": str(p.relative_to(run)), "sha256": sha(p), "bytes": p.stat().st_size} for p in files]
    (run / "hash_manifest.json").write_text(json.dumps(manifest, indent=1))
    (run / "SHA256SUMS").write_text("".join(f"{m['sha256']}  {m['path']}\n" for m in manifest))
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-dir")
    ap.add_argument("--steps", default=",".join(ORDER))
    a = ap.parse_args()
    run = Path(a.run_dir) if a.run_dir else ROOT / "evidence" / "runs" / dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for d in ("logs", "security", "tests", "metrics", "api"):
        (run / d).mkdir(parents=True, exist_ok=True)
    if not (run / "run_metadata.json").exists():
        (run / "run_metadata.json").write_text(json.dumps(metadata(run), indent=2))
    ledger_p = run / "commands.json"
    ledger = json.loads(ledger_p.read_text()) if ledger_p.exists() else []
    worst = 0
    for step in [s for s in ORDER if s in a.steps.split(",")]:
        if step == "finalize":
            continue
        for cmd in STEPS[step]:
            cmd = [c.replace("{run}", str(run)) for c in cmd]
            t0 = time.time()
            try:
                p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=3600)
                code, outp = p.returncode, p.stdout + p.stderr
            except FileNotFoundError as e:
                code, outp = 127, f"BLOCKED: {e}"
            (run / "logs" / f"{step}.log").write_text(redact(outp))
            ledger = [x for x in ledger if x["step"] != step] + [{"step": step, "command": " ".join(cmd).replace(str(run), "<run>").replace(str(ROOT), "."),
                                                                  "exit_code": code, "seconds": round(time.time() - t0, 1),
                                                                  "status": "ok" if code == 0 else ("BLOCKED" if code in (2, 127) and "BLOCKED" in outp else "FAILED"),
                                                                  "log": f"logs/{step}.log"}]
            ledger_p.write_text(json.dumps(ledger, indent=1))
            print(f"[{step}] exit={code} ({round(time.time() - t0, 1)}s)", flush=True)
            worst = max(worst, code)
    if "finalize" in a.steps.split(","):
        finalize(run)
        print(f"[finalize] hash manifest written: {run}")
    print(run)
    return 1 if worst else 0


if __name__ == "__main__":
    sys.exit(main())
