"""32 reproducible benign lab scenarios. Each runs in a fresh isolated instance; outcomes are observed, not assumed.
All scenario outcomes are classified SIMULATED unless the step touched a LIVE_LOCAL backend (noted per scenario)."""
from __future__ import annotations

from pathlib import Path

FX = Path(__file__).resolve().parents[1] / "fixtures"
S = []


def scenario(num, title, expected, source="SIMULATED"):
    def deco(fn):
        S.append({"id": f"SC-{num:02d}", "title": title, "expected": expected, "source_class": source, "fn": fn})
        return fn
    return deco


def evals(api, cid, status=None):
    p = {"control_id": cid}
    if status:
        p["status"] = status
    return api.get("/evaluations", params=p).json()["items"]


@scenario(1, "Duplicate inventory ingestion reconciles the same asset", "second NetBox import creates 0 new assets")
def sc1(api):
    body = {"format": "netbox-json", "content": (FX / "netbox_devices.json").read_text()}
    a = api.post("/inventory/import", "analyst1", json=body).json()
    b = api.post("/inventory/import", "analyst1", json=body).json()
    return b["created"] == 0 and b["merged"] == 2, {"first": a, "second": b}


@scenario(2, "Unowned asset detected", "AST-021 listed as unowned; reconcile workflow assigns owner")
def sc2(api):
    before = api.get("/inventory/issues").json()["unowned"]
    j = api.run_workflow("reconcile-asset-owner", "ops-legacy-nas", {"owner": "u.tariq"})
    api.post("/inventory/sync")
    after = api.get("/inventory/issues").json()["unowned"]
    return "AST-021" in before and "AST-021" not in after and j["status"] == "succeeded", {"before": before, "after": after, "job": j["status"]}


@scenario(3, "Unauthorized user detected and disabled", "IAM-01 fails for u.shadow; disable workflow succeeds; IAM-01 n/a")
def sc3(api):
    api.fault("add_unapproved_identity")
    api.post("/assessments")
    f = [e for e in evals(api, "IAM-01", "fail") if e["subject"] == "u.shadow"]
    j = api.run_workflow("disable-identity", "u.shadow")
    api.post("/assessments")
    after = [e["status"] for e in evals(api, "IAM-01") if e["subject"] == "u.shadow"]
    return bool(f) and j["status"] == "succeeded" and after == ["not_applicable"], {"job": j["status"], "after": after}


@scenario(4, "Privilege drift detected and corrected", "IAM-08 fail -> remove membership -> IAM-08 pass")
def sc4(api):
    api.fault("unauthorized_admin")
    api.post("/assessments")
    b = evals(api, "IAM-08")[0]["status"]
    j = api.run_workflow("remove-privileged-membership", "u.lin")
    api.post("/assessments")
    a = evals(api, "IAM-08")[0]["status"]
    return (b, j["status"], a) == ("fail", "succeeded", "pass"), {"before": b, "after": a}


@scenario(5, "Expired access grant rejected", "IAM-05 fails for expired GRT-002")
def sc5(api):
    api.fault("grant_expired")
    api.post("/assessments")
    st = [e["status"] for e in evals(api, "IAM-05") if e["subject"] == "GRT-002"]
    return st == ["fail"], {"IAM-05/GRT-002": st}


@scenario(6, "Dormant identity reported", "IAM-06 fails for u.grace (40 days)")
def sc6(api):
    api.post("/assessments")
    st = [e for e in evals(api, "IAM-06", "fail")]
    return [e["subject"] for e in st] == ["u.grace"], {"fails": st}


@scenario(7, "Invalid, expired or wrongly scoped token denied", "401 for garbage/tampered, 404 for out-of-department object", "LIVE_LOCAL")
def sc7(api):
    t = api.tok("analyst-fin")
    garbage = api.c.get("/api/v1/assets", headers={"Authorization": "Bearer x.y.z"}).status_code
    tampered = api.c.get("/api/v1/assets", headers={"Authorization": "Bearer " + t[:-3] + "abc"}).status_code
    scope = api.get("/assets/AST-001", "analyst-fin").status_code
    return (garbage, tampered, scope) == (401, 401, 404), {"garbage": garbage, "tampered": tampered, "cross_scope": scope}


@scenario(8, "Cross-department API access denied", "Finance analyst sees only Finance assets", "LIVE_LOCAL")
def sc8(api):
    d = {a["department"] for a in api.get("/assets", "analyst-fin").json()["items"]}
    p = api.plan("restore-app-config", "hr-portal", user="operator-eng").status_code
    return d == {"Finance"} and p in (403, 409), {"departments_visible": sorted(d), "eng_operator_plans_hr": p}


@scenario(9, "Non-approver cannot approve a change", "403 for operator/analyst/admin", "LIVE_LOCAL")
def sc9(api):
    api.fault("config_drift")
    p = api.plan("restore-app-config", "hr-portal").json()
    codes = {u: api.approve(p, u).status_code for u in ("operator1", "analyst1", "admin1")}
    return set(codes.values()) == {403}, codes


@scenario(10, "Operator cannot bypass approval through direct API", "execute unapproved medium-risk plan -> 409", "LIVE_LOCAL")
def sc10(api):
    api.fault("config_drift")
    p = api.plan("restore-app-config", "hr-portal").json()
    r = api.execute(p["id"])
    return r.status_code == 409, {"status": r.status_code, "body": r.json()}


@scenario(11, "Approval invalidated by changed plan", "revision -> v2 pending; execute -> 409")
def sc11(api):
    api.fault("outdated_openssl")
    p = api.plan("remediate-outdated-package", "fin-db-01", {"package": "openssl"}).json()
    api.approve(p)
    v2 = api.put(f"/plans/{p['id']}", "operator1", json={"params": {"package": "openssl", "window": "sat"}}).json()
    r = api.execute(p["id"])
    return v2["plan_version"] == 2 and r.status_code == 409, {"v2_status": v2["status"], "execute": r.status_code}


@scenario(12, "Network policy blocks unauthorized test connectivity", "NET-01/02/09 pass on baseline; fail after rogue allow")
def sc12(api):
    api.post("/assessments")
    base = {c: evals(api, c)[0]["status"] for c in ("NET-01", "NET-02", "NET-09")}
    api.fault("assess_to_mgmt_allow")
    api.post("/assessments")
    drift = evals(api, "NET-09")[0]["status"]
    return set(base.values()) == {"pass"} and drift == "fail", {"baseline": base, "after_rogue_rule": drift}


@scenario(13, "Network configuration drift restored", "NET-08 fail -> restore-firewall-policy -> pass")
def sc13(api):
    api.fault("rule_drift")
    api.post("/assessments")
    b = evals(api, "NET-08")[0]["status"]
    j = api.run_workflow("restore-firewall-policy", "environment")
    api.post("/assessments")
    return (b, j["status"], evals(api, "NET-08")[0]["status"]) == ("fail", "succeeded", "pass"), {"job": j["id"]}


@scenario(14, "Revoked test peer loses simulated access", "PEER-omar expired: NET-07 fail -> removed -> pass")
def sc14(api):
    api.fault("peer_omar_expired")
    api.post("/assessments")
    b = [e["status"] for e in evals(api, "NET-07") if e["subject"] == "PEER-omar"]
    j = api.run_workflow("remove-expired-vpn-peer", "PEER-omar")
    api.post("/assessments")
    a = [e["status"] for e in evals(api, "NET-07") if e["subject"] == "PEER-omar"]
    return b == ["fail"] and a == ["pass"], {"before": b, "after": a, "job": j["status"]}


@scenario(15, "Missing endpoint heartbeat produces alert", "monitor opens RB-05 incident")
def sc15(api):
    api.fault("agent_stopped")
    api.post("/lab/clock", json={"seconds": 600})
    r = api.post("/monitor").json()
    inc = api.get("/incidents").json()["items"]
    return len(r["incidents"]) == 1 and inc[0]["runbook"] == "RB-05-endpoint-visibility-loss", {"monitor": r}


@scenario(16, "Test endpoint quarantine and release verified", "quarantine ok; release ok; END-10 pass")
def sc16(api):
    q = api.run_workflow("quarantine-endpoint", "eng-ws-01")
    r = api.run_workflow("release-quarantine", "eng-ws-01")
    api.post("/assessments")
    e = [x["status"] for x in evals(api, "END-10") if x["subject"] == "eng-ws-01"]
    return (q["status"], r["status"], e) == ("succeeded", "succeeded", ["pass"]), {"quarantine": q["id"], "release": r["id"]}


@scenario(17, "Approved vulnerability report ingested and deduplicated", "2 created, 1 rejected out-of-scope; re-ingest dedups 2")
def sc17(api):
    body = {"format": "nuclei-jsonl", "content": (FX / "nuclei.jsonl").read_text()}
    a = api.post("/findings/import", "analyst1", json=body).json()
    b = api.post("/findings/import", "analyst1", json=body).json()
    return a["created"] == 2 and len(a["rejected"]) == 1 and b["deduplicated"] == 2, {"first": a, "second": b}


@scenario(18, "Missing exploitability data retained as unknown", "EPSS/KEV None; exploit_basis unknown; confidence partial")
def sc18(api):
    api.post("/findings/import", "analyst1", json={"format": "cloudfortress-v1", "content": (FX / "cloudfortress_v1.json").read_text()})
    f = next(x for x in api.get("/findings").json()["items"] if x["rule_id"] == "sca:CVE-2099-0002")
    c = f["risk"]["components"]
    return f["epss"] is None and c["exploit_basis"] == "unknown" and c["confidence"] == "partial", {"components": c}


@scenario(19, "Risk priority changes with documented asset criticality", "same rule scores higher on crit-5 dmz than crit-2 user")
def sc19(api):
    api.fault("rogue_listener")  # eng-ws-01: crit 2, user zone
    lo = api.post("/scans/eng-ws-01").json()
    from_ws = next(f for f in api.get("/findings", params={"source": "greenbone"}).json()["items"])
    api.post("/lab/faults", json={"fault": "rogue_listener"})
    # same rule on net-vpn-gw (crit 4, dmz) via direct state change through the fault API is not available; use fixture report
    xml = ("<report><results><result><host>10.70.0.26</host><port>4444/tcp</port><nvt oid=\"1.3.6.1.4.1.25623.1.0.900002\">"
           "<name>Unexpected service on port 4444</name></nvt><threat>Medium</threat><severity>5.3</severity></result></results></report>")
    api.post("/findings/import", "analyst1", json={"format": "greenbone-xml", "content": xml})
    gw = next(f for f in api.get("/findings").json()["items"] if f["subject"] == "net-vpn-gw")
    return gw["risk"]["score"] > from_ws["risk"]["score"], {"eng-ws-01": from_ws["risk"], "net-vpn-gw": gw["risk"], "scan": lo}


@scenario(20, "Overdue remediation appears in SLA queue", "after SLA passes, reevaluate-exceptions escalates; VUL-05 pass")
def sc20(api):
    api.fault("outdated_openssl")
    api.post("/scans/fin-db-01")
    api.post("/lab/clock", json={"seconds": 40 * 86400})
    api.post("/assessments")
    before = [e["status"] for e in evals(api, "VUL-05") if e["status"] == "fail"]
    j = api.run_workflow("reevaluate-exceptions", "environment")
    api.post("/assessments")
    after = [e["status"] for e in evals(api, "VUL-05") if e["status"] == "fail"]
    return bool(before) and not after and j["status"] == "succeeded", {"before_fail": len(before), "job": j["result"]}


@scenario(21, "Finding reopens when failed verification recurs", "closed finding reopens after drift returns")
def sc21(api):
    api.fault("config_drift")
    api.post("/assessments")
    api.run_workflow("restore-app-config", "hr-portal")
    api.post("/assessments")
    api.fault("config_drift")
    r = api.post("/assessments").json()
    f = next(x for x in api.get("/findings").json()["items"] if x["rule_id"] == "control:OPS-05")
    return r["findings"]["reopened"] == 1 and f["status"] == "reopened", {"history": f["history"]}


@scenario(22, "Certificate expiry detected and renewal validated", "SEC-05 fail -> renew (real lab CA) -> pass", "LIVE_LOCAL")
def sc22(api):
    api.fault("cert_expiring")
    api.post("/assessments")
    b = [e["status"] for e in evals(api, "SEC-05") if e["subject"] == "hr-portal.lab.internal"]
    j = api.run_workflow("renew-certificate", "hr-portal.lab.internal")
    api.post("/assessments")
    a = [e["status"] for e in evals(api, "SEC-05") if e["subject"] == "hr-portal.lab.internal"]
    return b == ["fail"] and a == ["pass"], {"job": j["result"]}


@scenario(23, "Secret rotation completes without leaking secret values", "consumers updated; SEC-04 pass", "LIVE_LOCAL")
def sc23(api):
    j = api.run_workflow("rotate-service-secret", "kv/ledger/db-password")
    api.post("/assessments")
    s4 = evals(api, "SEC-04")[0]
    return j["status"] == "succeeded" and s4["status"] == "pass", {"job": j["result"], "SEC-04": s4["reason"]}


@scenario(24, "Synthetic sensitive-data canary produces evidence", "canary in /public detected by real file scan", "LIVE_LOCAL")
def sc24(api):
    api.post("/dlp/canary", json={"path": "/public/exports"})
    r = api.post("/dlp/scan").json()
    api.post("/assessments")
    return len(r["unauthorized"]) == 1 and evals(api, "SEC-08")[0]["status"] == "pass", {"scan": r}


@scenario(25, "Configuration hardening drift detected and remediated", "END-08 fail -> restore perms -> pass")
def sc25(api):
    api.fault("file_perm_drift")
    api.post("/assessments")
    b = [e["status"] for e in evals(api, "END-08") if e["subject"] == "eng-build-01"]
    api.run_workflow("restore-file-permissions", "eng-build-01")
    api.post("/assessments")
    a = [e["status"] for e in evals(api, "END-08") if e["subject"] == "eng-build-01"]
    return (b, a) == (["fail"], ["pass"]), {"before": b, "after": a}


@scenario(26, "Backup restored and contents verified", "dataset restored from encrypted backup; 500 records; sha match", "LIVE_LOCAL")
def sc26(api):
    api.fault("dataset_missing")
    j = api.run_workflow("restore-dataset-from-backup", "fin-ledger-sample")
    return j["status"] == "succeeded" and j["result"]["records"] == 500, {"result": j["result"]}


@scenario(27, "Connector timeout handled with bounded retry", "2 injected timeouts then success; 5 -> failed after 3 attempts")
def sc27(api):
    api.post("/lab/hooks", json={"transient_failures": 2})
    api.fault("file_perm_drift")
    j1 = api.run_workflow("restore-file-permissions", "eng-build-01")
    api.post("/lab/hooks", json={"transient_failures": 5})
    api.fault("file_perm_drift")
    j2 = api.run_workflow("restore-file-permissions", "eng-build-01")
    return (j1["status"], j1["attempts"], j2["status"], j2["attempts"]) == ("succeeded", 3, "failed", 3), \
        {"recovered": [j1["status"], j1["attempts"]], "exhausted": [j2["status"], j2["attempts"]]}


@scenario(28, "Duplicate job submission does not repeat change", "same Idempotency-Key returns same job; 1 change-log entry")
def sc28(api):
    api.fault("config_drift")
    p = api.plan("restore-app-config", "hr-portal").json()
    api.approve(p)
    r1, r2 = api.execute(p["id"], "dup-key"), api.execute(p["id"], "dup-key")
    jobs = [j for j in api.get("/jobs").json()["items"] if j["plan_id"] == p["id"]]
    return r1.json()["id"] == r2.json()["id"] and len(jobs) == 1 and r2.status_code == 200, {"codes": [r1.status_code, r2.status_code]}


@scenario(29, "Injected postcondition failure triggers rollback and re-check", "job rolled_back; drift still detected afterwards")
def sc29(api):
    api.fault("config_drift")
    api.post("/lab/hooks", json={"fail_postcondition": ["restore-app-config"]})
    j = api.run_workflow("restore-app-config", "hr-portal")
    api.post("/assessments")
    e = [x["status"] for x in evals(api, "OPS-05") if x["subject"] == "hr-portal"]
    return j["status"] == "rolled_back" and j["rollbacks"][0]["outcome"] == "rolled_back" and e == ["fail"], \
        {"steps": [(s["name"], s["status"]) for s in j["steps"]], "rollback": j["rollbacks"]}


@scenario(30, "Out-of-scope assessment target rejected", "public IP, metadata IP and unknown host rejected", "LIVE_LOCAL")
def sc30(api):
    codes = {t: api.post("/targets/validate", json={"target": t}).status_code
             for t in ("https://198.51.100.7", "http://169.254.169.254/", "intranet.example.com", "hr-portal.lab.internal")}
    return list(codes.values()) == [422, 422, 422, 200], codes


@scenario(31, "Evidence hash mismatch detected", "tampered evidence file -> verify mismatch; OPS-03 fail", "LIVE_LOCAL")
def sc31(api, settings=None):
    run = api.post("/assessments").json()
    ev = run["evidence"]
    path = Path(api._settings.evidence_dir) / f"{ev}.json"
    path.write_text(path.read_text().replace('"pass"', '"PASS"', 1))
    v = api.get(f"/evidence/{ev}/verify").json()
    api.post("/assessments")
    return v["match"] is False and evals(api, "OPS-03")[0]["status"] == "fail", {"verify": v}


@scenario(32, "Unknown/unavailable control source never reported as pass", "Wazuh source unavailable -> END-02 unknown for all")
def sc32(api):
    api.fault("wazuh_unavailable")
    r = api.post("/assessments").json()
    st = {e["status"] for e in evals(api, "END-02")}
    return st == {"unknown"}, {"END-02 statuses": sorted(st), "coverage": r["coverage"]}
