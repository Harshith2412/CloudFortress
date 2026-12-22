#!/usr/bin/env python3
"""Measure peak RSS and runtime disk use of a real uvicorn process after seed + 30 assessments.
Usage: python3 scripts/measure_resources.py <out.json>"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab" / "scenarios"))
import httpx  # noqa: E402
from harness import PASSWORDS, make_settings  # noqa: E402


def proc_status(pid: int, key: str) -> int:
    for line in Path(f"/proc/{pid}/status").read_text().splitlines():
        if line.startswith(key):
            return int(line.split()[1])
    raise KeyError(key)


def main(out: str) -> int:
    td = Path(tempfile.mkdtemp())
    st = make_settings(td)
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    env = {**os.environ, "CF_PROFILE": "simulation", "CF_AUTH_MODE": "sim", "CF_DATABASE_URL": st.database_url,
           "CF_SIM_SIGNING_KEY": st.sim_signing_key, "CF_LAB_RUNTIME_DIR": st.lab_runtime_dir, "CF_EVIDENCE_DIR": st.evidence_dir,
           "PYTHONPATH": str(ROOT / "backend"), "CF_RATE_LIMIT_PER_MINUTE": "100000"}
    p = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning"], env=env)
    base = f"http://127.0.0.1:{port}/api/v1"
    try:
        for _ in range(100):
            try:
                httpx.get(base + "/health")
                break
            except httpx.HTTPError:
                time.sleep(0.1)
        tok = httpx.post(base + "/auth/login", json={"username": "admin1", "password": PASSWORDS["admin1"]}).json()["access_token"]
        h = {"Authorization": f"Bearer {tok}"}
        httpx.post(base + "/lab/seed", headers=h, params={"reset": True}, timeout=60)
        for _ in range(30):
            httpx.post(base + "/assessments", headers=h, timeout=60)
        peak, rss = proc_status(p.pid, "VmHWM"), proc_status(p.pid, "VmRSS")
    finally:
        p.terminate()
        p.wait()
    disk = sum(f.stat().st_size for f in td.rglob("*") if f.is_file())
    res = {"uvicorn_rss_kib": rss, "uvicorn_peak_rss_kib": peak, "after": "seed + 30 assessments", "runtime_disk_bytes": disk, "source_class": "LIVE_LOCAL"}
    Path(out).write_text(json.dumps(res, indent=1))
    print(json.dumps(res))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "evidence/resource_usage.json"))
