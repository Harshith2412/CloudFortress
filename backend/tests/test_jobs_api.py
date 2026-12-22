import uuid

from sqlalchemy import select


def _approved(api, wf="restore-app-config", target="hr-portal", fault="config_drift"):
    if fault:
        api.fault(fault)
    p = api.plan(wf, target).json()
    assert api.approve(p).status_code == 200
    return p


def test_operator_cannot_execute_without_approval(api):
    api.fault("config_drift")
    p = api.plan("restore-app-config", "hr-portal").json()
    r = api.execute(p["id"])
    assert r.status_code == 409 and "not executable" in r.json()["error"]


def test_non_approver_cannot_approve(api):
    api.fault("config_drift")
    p = api.plan("restore-app-config", "hr-portal").json()
    for user in ("operator1", "analyst1", "admin1", "auditor1"):
        assert api.approve(p, user).status_code == 403


def test_approval_must_match_hash(api):
    api.fault("config_drift")
    p = api.plan("restore-app-config", "hr-portal").json()
    r = api.post(f"/plans/{p['id']}/approvals", "approver1", json={"plan_version": 1, "plan_hash": "0" * 64})
    assert r.status_code == 409


def test_revised_plan_invalidates_approval(api):
    api.fault("outdated_openssl")
    p = api.plan("remediate-outdated-package", "fin-db-01", {"package": "openssl"}).json()
    assert api.approve(p).status_code == 200
    r = api.put(f"/plans/{p['id']}", "operator1", json={"params": {"package": "openssl", "note": "changed"}})
    assert r.status_code == 200 and r.json()["plan_version"] == 2 and r.json()["status"] == "pending_approval"
    assert api.execute(p["id"]).status_code == 409


def test_stale_plan_rejected_when_target_changed(api):
    p = _approved(api)
    api.fault("rogue_listener")  # unrelated asset: still fine
    api.post("/lab/faults", json={"fault": "config_drift"})  # re-apply same drift: no change
    from_state = api.get(f"/plans/{p['id']}").json()
    assert from_state["status"] == "approved"
    # now change the target in a way that alters the dry-run
    api.fault("rule_drift")
    p2 = _approved(api, "restore-firewall-policy", "environment", "user_to_db_allow")
    api.fault("inbound_allow")
    j = api.execute(p2["id"]).json()
    assert j["status"] == "rejected" and "stale" in j["result"]["reason"]


def test_plan_expiry(api):
    api.fault("config_drift")
    p = api.plan("restore-app-config", "hr-portal").json()
    api.post("/lab/clock", json={"seconds": 7200})
    assert api.approve(p).status_code == 409


def test_idempotent_execution(api):
    p = _approved(api)
    key = uuid.uuid4().hex
    r1, r2 = api.execute(p["id"], key), api.execute(p["id"], key)
    assert r1.status_code == 201 and r2.status_code == 200 and r1.json()["id"] == r2.json()["id"] and r2.json()["created"] is False
    jobs = [j for j in api.get("/jobs").json()["items"] if j["plan_id"] == p["id"]]
    assert len(jobs) == 1


def test_idempotency_key_required_and_not_reusable(api):
    p = _approved(api)
    assert api.post(f"/plans/{p['id']}/execute", "operator1").status_code == 422
    key = uuid.uuid4().hex
    assert api.execute(p["id"], key).status_code == 201
    p2 = _approved(api, "restore-file-permissions", "eng-build-01", "file_perm_drift")
    assert api.execute(p2["id"], key).status_code == 409


def test_concurrent_change_on_same_target_conflicts(api):
    api.fault("config_drift")
    api.fault("rogue_listener")
    p1 = api.plan("restore-app-config", "hr-portal").json()
    api.approve(p1)
    q = api.post(f"/plans/{p1['id']}/execute", "operator1", params={"wait": False}, headers={"Idempotency-Key": "k-1"})
    assert q.json()["status"] == "queued"
    p2 = api.plan("close-unapproved-listener", "eng-ws-01").json()
    api.approve(p2)
    assert api.execute(p2["id"]).status_code == 201  # different target: allowed
    api.fault("file_perm_drift")
    # a second plan for the busy target cannot be queued
    api.post("/lab/faults", json={"fault": "config_drift"})
    p3 = api.plan("restore-app-config", "hr-portal")
    if p3.status_code == 200:
        api.approve(p3.json())
        assert api.execute(p3.json()["id"]).status_code == 409
    w = api.post("/worker/run", "operator1").json()
    assert len(w["executed"]) == 1


def test_transient_failures_retried_with_bound(api):
    api.post("/lab/hooks", json={"transient_failures": 2})
    p = _approved(api)
    j = api.get(f"/jobs/{api.execute(p['id']).json()['id']}").json()
    assert j["status"] == "succeeded" and j["attempts"] == 3
    assert [s["status"] for s in j["steps"] if s["name"] == "apply"] == ["retry", "retry", "ok"]


def test_transient_exhaustion_fails_without_change(api):
    api.post("/lab/hooks", json={"transient_failures": 5})
    p = _approved(api)
    j = api.execute(p["id"]).json()
    assert j["status"] == "failed" and j["attempts"] == 3
    r = api.post("/assessments").json()
    ev = api.get("/evaluations", params={"control_id": "OPS-05", "status": "fail"}).json()["items"]
    assert any(e["subject"] == "hr-portal" for e in ev) and r["run_id"]


def test_postcondition_failure_rolls_back(api):
    api.post("/lab/hooks", json={"fail_postcondition": ["restore-app-config"]})
    p = _approved(api)
    j = api.get(f"/jobs/{api.execute(p['id']).json()['id']}").json()
    assert j["status"] == "rolled_back" and j["rollbacks"][0]["outcome"] == "rolled_back"
    assert api.get("/lab/topology").status_code == 200
    ev = api.get("/evaluations", params={"control_id": "OPS-05"})  # re-check from a new assessment
    api.post("/assessments")
    ev = api.get("/evaluations", params={"control_id": "OPS-05", "status": "fail"}).json()["items"]
    assert [e["subject"] for e in ev] == ["hr-portal"]  # state returned to before-state


def test_irreversible_failure_escalates(api):
    api.post("/lab/hooks", json={"fail_postcondition": ["revoke-identity-sessions"]})
    p = api.plan("revoke-identity-sessions", "u.ada").json()
    api.approve(p)
    j = api.get(f"/jobs/{api.execute(p['id']).json()['id']}").json()
    assert j["status"] == "needs_attention" and j["rollbacks"][0]["outcome"] == "not_possible"
    inc = api.get("/incidents").json()["items"]
    assert any(i["id"] == j["result"]["escalated_incident"] for i in inc)


def test_rollback_failure_needs_attention(api):
    api.post("/lab/hooks", json={"fail_postcondition": ["restore-app-config"], "fail_rollback": ["restore-app-config"]})
    p = _approved(api)
    j = api.execute(p["id"]).json()
    assert j["status"] == "needs_attention"


def test_pre_approved_low_risk_auto_executes(api):
    api.fault("file_perm_drift")
    p = api.plan("restore-file-permissions", "eng-build-01").json()
    j = api.execute(p["id"]).json()
    assert j["status"] == "succeeded" and j["result"]["approval"] == "policy:pre-approved-low-risk"


def test_separation_of_duties_author_cannot_approve(api, settings):
    from app.auth.core import Principal
    from app.db import Database
    from app.jobs.context import LabBackends
    from app.jobs.service import WorkflowError
    from app.services import Platform
    db = Database(settings.database_url).SessionLocal()
    pl = Platform(db, settings, LabBackends.at(settings.lab_runtime_dir, settings.evidence_dir))
    dual = Principal("dual", {"operator", "approver"}, {"*"})
    from app.simulator.faults import apply_fault
    apply_fault("config_drift", pl.env.state)
    pl.env.save()
    plan = pl.jobs.create_plan(dual, "restore-app-config", "hr-portal", {})
    try:
        pl.jobs.approve(dual, plan.id, plan.plan_version, plan.plan_hash)
        raise AssertionError("author approved own plan")
    except WorkflowError as e:
        assert e.code == 403


def test_stale_running_jobs_recovered_to_needs_attention(api, settings):
    from app.db import Database
    from app.models import Job
    p = _approved(api)
    api.post(f"/plans/{p['id']}/execute", "operator1", params={"wait": False}, headers={"Idempotency-Key": "stale-1"})
    db = Database(settings.database_url).SessionLocal()
    j = db.execute(select(Job)).scalars().first()
    j.status = "running"
    db.commit()
    r = api.post("/worker/run", "operator1", params={"recover": True}).json()
    assert r["recovered"] == [j.id]
    assert api.get(f"/jobs/{j.id}").json()["status"] == "needs_attention"


def test_change_log_controls_pass_after_jobs(api):
    p = _approved(api)
    api.execute(p["id"])
    api.post("/assessments")
    for cid in ("OPS-06", "OPS-07", "OPS-08"):
        items = api.get("/evaluations", params={"control_id": cid}).json()["items"]
        assert items[0]["status"] == "pass", (cid, items)
