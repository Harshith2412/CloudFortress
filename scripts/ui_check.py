#!/usr/bin/env python3
"""Starts a real uvicorn server on loopback with a seeded, partially remediated environment, then runs the browser check."""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab" / "scenarios"))
from harness import PASSWORDS, make_settings  # noqa: E402

CHROME_CANDIDATES = ["/opt/pw-browsers/chromium_headless_shell-1243/chrome-headless-shell-linux64/chrome-headless-shell"]


def main(out: str) -> int:
    chrome = os.environ.get("CHROME_PATH") or next((c for c in CHROME_CANDIDATES if Path(c).exists()), None) or shutil.which("chromium")
    pp = os.environ.get("PUPPETEER_PATH") or "/opt/npm-tools/node_modules/puppeteer"
    if not chrome or not Path(pp).exists() or not shutil.which("node"):
        print("BLOCKED: headless browser or puppeteer not available")
        return 2
    with tempfile.TemporaryDirectory() as td:
        st = make_settings(Path(td))
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        env = {**os.environ, "CF_PROFILE": "simulation", "CF_AUTH_MODE": "sim", "CF_DATABASE_URL": st.database_url,
               "CF_SIM_SIGNING_KEY": st.sim_signing_key, "CF_LAB_RUNTIME_DIR": st.lab_runtime_dir, "CF_EVIDENCE_DIR": st.evidence_dir,
               "CF_CORS_ORIGINS": f'["http://127.0.0.1:{port}"]', "PYTHONPATH": str(ROOT / "backend")}
        proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning"],
                                env=env, cwd=ROOT)
        try:
            import httpx
            base = f"http://127.0.0.1:{port}"
            for _ in range(100):
                try:
                    if httpx.get(base + "/api/v1/health", timeout=1).status_code == 200:
                        break
                except httpx.HTTPError:
                    time.sleep(0.1)
            tok = httpx.post(base + "/api/v1/auth/login", json={"username": "admin1", "password": PASSWORDS["admin1"]}).json()["access_token"]
            h = {"Authorization": f"Bearer {tok}"}
            httpx.post(base + "/api/v1/lab/seed", headers=h, params={"reset": True}, timeout=60)
            for fault in ("user_to_db_allow", "config_drift", "agent_stopped"):
                httpx.post(base + "/api/v1/lab/faults", headers=h, json={"fault": fault})
            httpx.post(base + "/api/v1/lab/clock", headers=h, json={"seconds": 600})
            httpx.post(base + "/api/v1/assessments", headers=h, timeout=60)
            httpx.post(base + "/api/v1/monitor", headers=h, timeout=60)
            r = subprocess.run(["node", str(ROOT / "scripts" / "ui_check.mjs"), base, "admin1", PASSWORDS["admin1"], out],
                               env={**os.environ, "CHROME_PATH": chrome, "PUPPETEER_PATH": pp}, timeout=240)
            return r.returncode
        finally:
            proc.terminate()
            proc.wait(10)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "evidence/ui"))
