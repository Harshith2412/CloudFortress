"""Report generation from actual stored records."""
from __future__ import annotations

from sqlalchemy import select

from .models import ControlEvaluation, Finding, Incident, Job, RemediationPlan, RiskAssessment
from .policies.engine import coverage


def summary(pl, principal) -> dict:
    s = pl.db
    last = s.execute(select(ControlEvaluation.run_id).order_by(ControlEvaluation.id.desc()).limit(1)).scalar_one_or_none()
    evs = list(s.execute(select(ControlEvaluation).where(ControlEvaluation.run_id == last)).scalars()) if last else []
    cov = coverage([{"status": e.status, "control_id": e.control_id} for e in evs]) if evs else None
    fails = sorted({(e.control_id, e.subject, e.reason) for e in evs if e.status in ("fail", "unknown")})
    findings = []
    for f in s.execute(select(Finding)).scalars():
        if not principal.in_scope(f.department):
            continue
        r = s.execute(select(RiskAssessment).where(RiskAssessment.finding_id == f.id).order_by(RiskAssessment.id.desc()).limit(1)).scalar_one_or_none()
        findings.append({"id": f.id, "subject": f.subject, "department": f.department, "severity": f.severity, "status": f.status,
                         "priority": r.priority if r else None, "score": r.score if r else None, "source_class": f.source_class, "title": f.title})
    findings.sort(key=lambda x: -(x["score"] or 0))
    jobs = []
    for j in s.execute(select(Job)).scalars():
        p = s.get(RemediationPlan, j.plan_id)
        jobs.append({"id": j.id, "workflow": p.workflow, "target": p.target, "status": j.status, "approval": j.result.get("approval")})
    return {"profile": pl.settings.profile, "generated_at_sim_clock": pl.env.state["clock"], "assessment_run": last, "coverage": cov,
            "failing_or_unknown": [{"control_id": c, "subject": su, "reason": r} for c, su, r in fails],
            "findings": findings, "jobs": jobs,
            "incidents": [{"id": i.id, "title": i.title, "status": i.status, "severity": i.severity} for i in s.execute(select(Incident)).scalars()],
            "classification_note": "All environment observations in the simulation profile are SIMULATED; they are not observations of a real enterprise."}


def to_markdown(d: dict) -> str:
    c = d["coverage"] or {}
    lines = ["# CloudFortress Summary Report", "", f"- Profile: **{d['profile']}** (results are {('SIMULATED' if d['profile']=='simulation' else 'LIVE')})",
             f"- Simulation clock: {d['generated_at_sim_clock']}", f"- Assessment run: {d['assessment_run']}", ""]
    if c:
        lines += ["## Control coverage", "", f"Formula: `{c['formula']}`; denominator {c['denominator']} of {c['evaluations']} evaluations.", "",
                  "| status | count |", "|---|---|"] + [f"| {k} | {v} |" for k, v in c["counts"].items()] + ["", f"Pass ratio: {c['pass_ratio']}", ""]
    lines += ["## Failing or unknown controls", "", "| control | subject | reason |", "|---|---|---|"]
    lines += [f"| {x['control_id']} | {x['subject']} | {x['reason']} |" for x in d["failing_or_unknown"]] or ["| none | | |"]
    lines += ["", "## Findings (by risk)", "", "| id | subject | priority | score | status | source class |", "|---|---|---|---|---|---|"]
    lines += [f"| {f['id']} | {f['subject']} | {f['priority']} | {f['score']} | {f['status']} | {f['source_class']} |" for f in d["findings"][:50]]
    lines += ["", "## Remediation jobs", "", "| job | workflow | target | status | approval |", "|---|---|---|---|---|"]
    lines += [f"| {j['id']} | {j['workflow']} | {j['target']} | {j['status']} | {j['approval']} |" for j in d["jobs"]]
    lines += ["", f"_{d['classification_note']}_", ""]
    return "\n".join(lines)
