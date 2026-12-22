#!/usr/bin/env python3
"""Reproducible demonstration (simulation profile):
 A) failing control -> finding -> risk -> triage -> plan -> approval -> execution -> independent verification -> evidence -> report
 B) forced failure -> rollback -> re-check -> evidence
Writes JSON/Markdown artifacts to --out. All environment observations are SIMULATED."""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab" / "scenarios"))
from harness import instance  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="evidence/demo")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    w = lambda n, d: (out / n).write_text(json.dumps(d, indent=2, default=str) if not isinstance(d, str) else d)  # noqa: E731
    with tempfile.TemporaryDirectory() as td, instance(Path(td)) as (api, s):
        w("00_inventory.json", api.get("/assets", params={"limit": 500}).json())
        pre = api.post("/assessments", "analyst1").json()
        w("01_assessment_baseline.json", pre)
        print("baseline coverage", pre["coverage"]["counts"])
        # Introduce a misconfiguration in the lab: user zone can reach the database zone.
        api.fault("user_to_db_allow")
        failing = api.post("/assessments", "analyst1").json()
        w("02_assessment_failing.json", failing)
        before = api.get("/findings", "analyst1").json()
        w("03_findings_before.json", before)
        f = next(x for x in before["items"] if x["rule_id"] == "control:NET-01")
        print("finding", f["id"], f["risk"]["priority"], f["risk"]["score"])
        tri = [api.post(f"/findings/{x['id']}/triage", "analyst1", json={"owner": "u.sam", "note": "network policy owner"}).json()
               for x in before["items"] if x["rule_id"] in ("control:NET-01", "control:NET-08")]
        w("03b_triage.json", tri)
        plan = api.plan("restore-firewall-policy", "environment").json()
        w("04_plan_dry_run.json", plan)
        bad = api.approve(plan, "operator1")
        appr = api.approve(plan, "approver1").json()
        w("05_approval.json", {"operator_attempt_status": bad.status_code, "approval": appr})
        job = api.get(f"/jobs/{api.execute(plan['id']).json()['id']}", "auditor1").json()
        w("06_job.json", job)
        print("job", job["id"], job["status"])
        post = api.post("/assessments", "analyst1").json()
        w("07_assessment_after.json", post)
        after = api.get("/findings", "analyst1").json()
        w("08_findings_after.json", after)
        w("09_evidence_verify.json", api.get(f"/evidence/{job['result']['evidence']}/verify").json())
        # B) forced failure with rollback
        api.fault("config_drift")
        api.post("/lab/hooks", json={"fail_postcondition": ["restore-app-config"]})
        fj = api.run_workflow("restore-app-config", "hr-portal")
        recheck = api.post("/assessments", "analyst1").json()
        w("10_failure_rollback_job.json", fj)
        w("11_recheck_after_rollback.json", {"OPS-05": [e for e in api.get("/evaluations", params={"control_id": "OPS-05"}).json()["items"]
                                                         if e["subject"] == "hr-portal"], "run": recheck["run_id"]})
        print("failure job", fj["id"], fj["status"], fj["rollbacks"][0]["outcome"] if fj["rollbacks"] else None)
        w("12_report.md", api.get("/reports/summary", "auditor1", params={"fmt": "md"}).text)
        w("13_report.csv", api.get("/reports/summary", "auditor1", params={"fmt": "csv"}).text)
        w("14_audit_verify.json", api.get("/audit/verify", "auditor1").json())
        w("15_audit_log.json", api.get("/audit", "auditor1", params={"limit": 2000}).json())
        w("api_calls.json", api.log)
        cnt = lambda d, st: sum(1 for x in d["items"] if x["status"] in st)  # noqa: E731
        summary = {"source_class": "SIMULATED",
                   "coverage_before": failing["coverage"], "coverage_after": post["coverage"],
                   "open_findings_before": cnt(before, ("open", "reopened")), "open_findings_after": cnt(after, ("open", "reopened")),
                   "demo_job": {"id": job["id"], "status": job["status"]},
                   "failure_job": {"id": fj["id"], "status": fj["status"], "rollback": fj["rollbacks"]},
                   "ok": job["status"] == "succeeded" and fj["status"] == "rolled_back" and bad.status_code == 403}
        w("summary.json", summary)
        print(json.dumps({k: summary[k] for k in ("open_findings_before", "open_findings_after", "ok")}))
        return 0 if summary["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
