#!/usr/bin/env python3
"""Repeatable small-scale measurements on THIS host. Raw values are written; nothing is extrapolated.
Note: control-plane timings are real wall-clock values; the environment being assessed is the simulator."""
from __future__ import annotations

import argparse
import json
import os
import platform
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab" / "scenarios"))
from harness import PASSWORDS, instance, make_settings  # noqa: E402


def stats(xs):
    xs = sorted(xs)
    return {"n": len(xs), "min": round(xs[0], 6), "median": round(statistics.median(xs), 6),
            "p95": round(xs[min(len(xs) - 1, int(0.95 * len(xs)))], 6), "max": round(xs[-1], 6), "unit": "seconds", "raw": [round(x, 6) for x in xs]}


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="evidence/metrics.json")
    ap.add_argument("--n", type=int, default=20)
    a = ap.parse_args()
    res = {"environment": {"host_arch": platform.machine(), "python": platform.python_version(), "cpus": os.cpu_count(),
                           "profile": "simulation", "note": "single-host, small synthetic workload; not a production benchmark"}}
    with tempfile.TemporaryDirectory() as td, instance(Path(td)) as (api, s):
        t = []
        for _ in range(a.n):
            t0 = time.perf_counter()
            r = api.post("/assessments").json()
            t.append(time.perf_counter() - t0)
        res["assessment_duration"] = {**stats(t), "evaluations_per_run": r["coverage"]["evaluations"],
                                      "method": "POST /assessments in-process (inventory sync + 60 controls + evidence write)"}
        res["assessment_throughput_evals_per_s"] = round(r["coverage"]["evaluations"] / statistics.median(t), 1)
        # observation -> alert
        t = []
        for i in range(5):
            api.post("/lab/seed", params={"reset": True})
            api.fault("agent_stopped")
            api.post("/lab/clock", json={"seconds": 600})
            t0 = time.perf_counter()
            m = api.post("/monitor").json()
            t.append(time.perf_counter() - t0)
            assert m["incidents"] or i > 0
        res["observation_to_alert"] = {**stats(t), "method": "POST /monitor after simulated heartbeat loss -> incident created (processing latency only)"}
        # approved change -> verified
        t = []
        for _ in range(10):
            api.fault("config_drift")
            p = api.plan("restore-app-config", "hr-portal").json()
            api.approve(p)
            t0 = time.perf_counter()
            j = api.execute(p["id"]).json()
            t.append(time.perf_counter() - t0)
            assert j["status"] == "succeeded", j
        res["approved_change_to_verification"] = {**stats(t), "method": "POST execute (wait) incl. revalidate, apply, policy re-check, evidence"}
        # rollback outcomes
        outcomes = []
        for _ in range(5):
            api.fault("config_drift")
            api.post("/lab/hooks", json={"fail_postcondition": ["restore-app-config"]})
            outcomes.append(api.run_workflow("restore-app-config", "hr-portal")["status"])
            api.run_workflow("restore-app-config", "hr-portal")
        res["rollback_outcomes"] = {"n": len(outcomes), "rolled_back": outcomes.count("rolled_back"), "raw": outcomes}
        # restore time (LIVE_LOCAL file backend)
        from app.integrations.local_lab import LocalBackup
        b = LocalBackup(Path(s.lab_runtime_dir))
        bk = b.latest("fin-ledger-sample")
        t = [b.restore(bk["id"], Path(td) / f"r{i}")["seconds"] for i in range(10)]
        res["backup_restore"] = {**stats(t), "records": bk["records"], "source_class": "LIVE_LOCAL", "method": "decrypt+extract+sha256/record verify"}
    # control-plane DB backup/restore (LIVE_LOCAL): copy sqlite via backup API and verify row counts
    with tempfile.TemporaryDirectory() as td, instance(Path(td)) as (api, s):
        api.post("/assessments")
        import sqlite3
        src = s.database_url.replace("sqlite:///", "")
        t0 = time.perf_counter()
        dst = Path(td) / "restore" / "cf-restored.db"
        dst.parent.mkdir()
        with sqlite3.connect(src) as a_, sqlite3.connect(dst) as b_:
            a_.backup(b_)
        counts = {}
        for tbl in ("assets", "control_evaluations", "audit_events", "findings"):
            with sqlite3.connect(src) as x, sqlite3.connect(dst) as y:
                counts[tbl] = [x.execute(f"select count(*) from {tbl}").fetchone()[0], y.execute(f"select count(*) from {tbl}").fetchone()[0]]  # nosec B608 fixed names
        res["control_plane_db_restore"] = {"seconds": round(time.perf_counter() - t0, 4), "row_counts_src_vs_restored": counts,
                                           "verified": all(v[0] == v[1] for v in counts.values()), "source_class": "LIVE_LOCAL"}
    # HTTP latency against a real uvicorn server over loopback (LIVE_LOCAL)
    with tempfile.TemporaryDirectory() as td:
        st = make_settings(Path(td))
        port = free_port()
        env = {**os.environ, "CF_PROFILE": "simulation", "CF_AUTH_MODE": "sim", "CF_DATABASE_URL": st.database_url,
               "CF_SIM_SIGNING_KEY": st.sim_signing_key, "CF_LAB_RUNTIME_DIR": st.lab_runtime_dir, "CF_EVIDENCE_DIR": st.evidence_dir,
               "CF_RATE_LIMIT_PER_MINUTE": "100000", "PYTHONPATH": str(ROOT / "backend")}
        proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port), "--log-level", "warning"],
                                env=env, cwd=ROOT)
        try:
            import httpx
            base = f"http://127.0.0.1:{port}/api/v1"
            for _ in range(100):
                try:
                    if httpx.get(base + "/health", timeout=1).status_code == 200:
                        break
                except httpx.HTTPError:
                    time.sleep(0.1)
            tok = httpx.post(base + "/auth/login", json={"username": "admin1", "password": PASSWORDS["admin1"]}).json()["access_token"]
            h = {"Authorization": f"Bearer {tok}"}
            httpx.post(base + "/lab/seed", headers=h, params={"reset": True}, timeout=60)
            httpx.post(base + "/assessments", headers=h, timeout=60)
            with httpx.Client(headers=h, timeout=10) as c:
                for path in ("/health", "/assets?limit=50", "/findings?limit=50", "/status"):
                    xs = []
                    for _ in range(50):
                        t0 = time.perf_counter()
                        assert c.get(base + path).status_code == 200
                        xs.append(time.perf_counter() - t0)
                    res.setdefault("http_latency_loopback", {})[path] = stats(xs)
            res["http_latency_loopback"]["method"] = "uvicorn 1 worker, httpx client, 127.0.0.1, sequential, 50 samples per route"
            res["http_latency_loopback"]["source_class"] = "LIVE_LOCAL"
        finally:
            proc.terminate()
            proc.wait(10)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(res, indent=2))
    print(json.dumps({k: (v.get("median") if isinstance(v, dict) and "median" in v else None) for k, v in res.items()}, indent=1))
    _ = uuid
    return 0


if __name__ == "__main__":
    sys.exit(main())
