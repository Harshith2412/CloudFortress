"""End-to-end: seeded env -> failing assessment -> finding -> risk -> plan -> approval -> execution -> verification -> evidence -> report."""


def test_full_lifecycle(api):
    api.fault("user_to_db_allow")
    run = api.post("/assessments", "analyst1").json()
    assert run["findings"]["opened"] >= 2  # NET-01 and NET-08
    f = next(x for x in api.get("/findings", params={"status": "open"}).json()["items"] if x["rule_id"] == "control:NET-01")
    assert f["risk"]["priority"] in ("P1", "P2") and f["sla_due"]
    plan = api.plan("restore-firewall-policy", "environment").json()
    assert plan["dry_run"]["changes"][0]["items"]
    assert api.approve(plan).status_code == 200
    job = api.get(f"/jobs/{api.execute(plan['id']).json()['id']}").json()
    assert job["status"] == "succeeded"
    run2 = api.post("/assessments", "analyst1").json()
    assert run2["findings"]["closed"] >= 2
    fin = api.get(f"/findings/{f['id']}").json()
    assert fin["status"] == "closed" and fin["history"][-1]["verified_by_reassessment"] is True
    assert api.get(f"/evidence/{job['result']['evidence']}/verify").json()["match"]
    md = api.get("/reports/summary", "auditor1", params={"fmt": "md"}).text
    assert job["id"] in md and "SIMULATED" in md
    csv = api.get("/reports/summary", "auditor1", params={"fmt": "csv"}).text
    assert csv.startswith("finding_id,")
    assert api.get("/audit/verify", "auditor1").json()["ok"]


def test_forced_failure_rollback_and_recurrence(api):
    api.fault("config_drift")
    api.post("/assessments")
    api.post("/lab/hooks", json={"fail_postcondition": ["restore-app-config"]})
    p = api.plan("restore-app-config", "hr-portal").json()
    api.approve(p)
    j = api.get(f"/jobs/{api.execute(p['id']).json()['id']}").json()
    assert j["status"] == "rolled_back"
    # retry with a fresh plan now that the hook is consumed
    p2 = api.plan("restore-app-config", "hr-portal").json()
    api.approve(p2)
    assert api.execute(p2["id"]).json()["status"] == "succeeded"
    api.post("/assessments")
    f = next(x for x in api.get("/findings").json()["items"] if x["rule_id"] == "control:OPS-05")
    assert f["status"] == "closed"
    api.fault("config_drift")  # recurrence
    r = api.post("/assessments").json()
    assert r["findings"]["reopened"] == 1
    assert api.get(f"/findings/{f['id']}").json()["status"] == "reopened"
