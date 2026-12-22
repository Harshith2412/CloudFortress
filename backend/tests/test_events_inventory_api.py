from pathlib import Path

FX = Path(__file__).resolve().parents[2] / "lab" / "fixtures"
TS = "2026-12-01T08:55:00+00:00"


def ev(**kw):
    base = {"category": "network", "type": "ids_alert", "source": "suricata-sim", "asset": "hr-portal", "severity": "high", "source_ts": TS,
            "data": {"sig": "ET SCAN synthetic"}}
    base.update(kw)
    return base


def test_event_dedup_and_single_incident(api):
    r = api.post("/events", "svc-collector", json=[ev(id="e1"), ev(id="e1"), ev(id="e2", source_ts="2026-12-01T08:57:00+00:00")]).json()
    assert r["accepted"] == 2 and r["duplicates"] == 1 and len(r["incidents"]) == 1
    items = api.get("/events").json()["items"]
    assert max(i["alert_count"] for i in items) == 2


def test_out_of_order_and_invalid_events(api):
    r = api.post("/events", "svc-collector", json=[ev(id="late", source_ts="2026-12-01T08:00:00+00:00", severity="low"),
                                                   ev(id="early", source_ts="2026-12-01T08:30:00+00:00", severity="low"),
                                                   ev(id="future", source_ts="2027-06-01T00:00:00+00:00"),
                                                   ev(id="badcat", category="weird"), {"id": "nots"}]).json()
    assert r["accepted"] == 2 and len(r["invalid"]) == 3
    ids = [i["id"] for i in api.get("/events").json()["items"]]
    assert ids.index("early") < ids.index("late")


def test_event_secrets_redacted(api):
    api.post("/events", "svc-collector", json=[ev(id="s1", severity="low", data={"password": "hunter2", "msg": "token=abcdefghijklmnopqr"})])
    p = next(i for i in api.get("/events").json()["items"] if i["id"] == "s1")["payload"]
    assert p["password"] == "[REDACTED]" and "abcdefghijklmnopqr" not in p["msg"]


def test_heartbeat_loss_opens_incident_and_lifecycle(api):
    api.fault("agent_stopped")
    api.post("/lab/clock", json={"seconds": 600})
    r = api.post("/monitor").json()
    assert len(r["incidents"]) == 1
    iid = r["incidents"][0]
    assert api.post(f"/incidents/{iid}/assign", "analyst1", json={"owner": "analyst1"}).status_code == 200
    assert api.post(f"/incidents/{iid}/triage", "analyst1", json={"severity": "high"}).json()["status"] == "open"
    p = api.plan("restore-monitoring-agent", "eng-ws-01", incident_id=iid).json()
    api.post(f"/incidents/{iid}/contain", "analyst1", json={"note": "agent restart planned"})
    api.post(f"/incidents/{iid}/recover", "analyst1", json={})
    assert api.post(f"/incidents/{iid}/close", "analyst1", json={}).status_code == 409
    api.approve(p)
    assert api.execute(p["id"]).json()["status"] == "succeeded"
    assert api.post(f"/incidents/{iid}/close", "analyst1", json={}).json()["status"] == "closed"


def test_inventory_import_reconciles_sources(api):
    nb = api.post("/inventory/import", "analyst1", json={"format": "netbox-json", "content": (FX / "netbox_devices.json").read_text()}).json()
    assert nb == {"created": 1, "merged": 1, "rejected": []}
    gl = api.post("/inventory/import", "analyst1", json={"format": "glpi-csv", "content": (FX / "glpi_assets.csv").read_text()}).json()
    assert gl["created"] == 1 and gl["merged"] == 1 and len(gl["rejected"]) == 2
    assert api.get("/assets").json()["total"] == 24


def test_repeat_sync_is_idempotent_and_unowned_detected(api):
    a = api.post("/inventory/sync").json()
    b = api.post("/inventory/sync").json()
    assert a["created"] == b["created"] == 0 and b["assets"] == 22
    assert "AST-021" in api.get("/inventory/issues").json()["unowned"]


def test_malformed_inventory_rejected(api):
    assert api.post("/inventory/import", "analyst1", json={"format": "netbox-json", "content": "{"}).status_code == 422
    assert api.post("/inventory/import", "analyst1", json={"format": "xlsx", "content": ""}).status_code == 422


def test_report_ingest_dedup_and_scope(api):
    body = {"format": "nuclei-jsonl", "content": (FX / "nuclei.jsonl").read_text()}
    r1 = api.post("/findings/import", "analyst1", json=body).json()
    r2 = api.post("/findings/import", "analyst1", json=body).json()
    assert r1["created"] == 2 and len(r1["rejected"]) == 1 and r2["created"] == 0 and r2["deduplicated"] == 2


def test_unknown_epss_kept_unknown_in_risk(api):
    api.post("/findings/import", "analyst1", json={"format": "cloudfortress-v1", "content": (FX / "cloudfortress_v1.json").read_text()})
    fs = {f["rule_id"]: f for f in api.get("/findings").json()["items"]}
    unk = fs["sca:CVE-2099-0002"]
    assert unk["epss"] is None and unk["risk"]["components"]["exploit_basis"] == "unknown"
    assert fs["sca:CVE-2099-0001"]["risk"]["components"]["exploit_basis"] == "epss"


def test_exception_lifecycle(api):
    e = api.post("/exceptions", "analyst1", json={"control_id": "IAM-06", "subject": "u.grace", "owner": "u.ada",
                                                  "justification": "sabbatical", "days": 30}).json()
    assert api.post(f"/exceptions/{e['id']}/decision", "analyst1", json={"approve": True}).status_code == 403
    assert api.post(f"/exceptions/{e['id']}/decision", "approver1", json={"approve": True}).json()["status"] == "active"
    api.post("/assessments")
    items = api.get("/evaluations", params={"control_id": "IAM-06", "status": "exception"}).json()["items"]
    assert [i["subject"] for i in items] == ["u.grace"]
    bad = api.post("/exceptions", "analyst1", json={"control_id": "IAM-06", "subject": "*", "owner": "x", "justification": "j", "days": 5})
    assert bad.status_code == 422
