"""Each of the 18 workflows executed through the API with approval and independent verification (SIMULATED profile)."""
import pytest


def _finding_for_openssl(api):
    api.fault("outdated_openssl")
    api.post("/scans/fin-db-01")
    return next(f["id"] for f in api.get("/findings", params={"source": "greenbone"}).json()["items"])


def _expired_exception(api):
    e = api.post("/exceptions", "analyst1", json={"control_id": "END-03", "subject": "eng-ws-02", "owner": "u.lin",
                                                  "justification": "vendor image pending", "days": 1}).json()
    assert api.post(f"/exceptions/{e['id']}/decision", "approver1", json={"approve": True}).status_code == 200
    api.post("/lab/clock", json={"seconds": 2 * 86400})


CASES = {
    "reconcile-asset-owner": (None, "ops-legacy-nas", {"owner": "u.tariq"}),
    "disable-identity": (None, "u.grace", {}),
    "remove-privileged-membership": ("unauthorized_admin", "u.lin", {}),
    "revoke-identity-sessions": (None, "u.ada", {}),
    "remove-expired-vpn-peer": ("peer_omar_expired", "PEER-omar", {}),
    "restore-firewall-policy": ("user_to_db_allow", "environment", {}),
    "quarantine-endpoint": (None, "eng-ws-01", {}),
    "release-quarantine": ("__quarantine__", "eng-ws-01", {}),
    "restore-monitoring-agent": ("agent_stopped", "eng-ws-01", {}),
    "remediate-outdated-package": ("outdated_openssl", "fin-db-01", {"package": "openssl"}),
    "close-unapproved-listener": ("rogue_listener", "eng-ws-01", {}),
    "restore-file-permissions": ("file_perm_drift", "eng-build-01", {}),
    "rotate-service-secret": ("secret_rotation_overdue", "kv/ci/registry-token", {}),
    "renew-certificate": ("cert_expiring", "hr-portal.lab.internal", {}),
    "restore-app-config": ("config_drift", "hr-portal", {}),
    "open-vuln-ticket": ("__finding__", None, {"owner": "u.omar"}),
    "restore-dataset-from-backup": ("dataset_missing", "fin-ledger-sample", {}),
    "reevaluate-exceptions": ("__exception__", "environment", {}),
}


@pytest.mark.parametrize("wf", sorted(CASES))
def test_workflow_executes_and_verifies(api, wf):
    fault, target, params = CASES[wf]
    if fault == "__quarantine__":
        assert api.run_workflow("quarantine-endpoint", "eng-ws-01")["status"] == "succeeded"
    elif fault == "__finding__":
        target = _finding_for_openssl(api)
    elif fault == "__exception__":
        _expired_exception(api)
    elif fault:
        api.fault(fault)
    job = api.run_workflow(wf, target, params)
    assert job["status"] == "succeeded", job
    names = [s["name"] for s in job["steps"]]
    assert names[:4] == ["revalidate", "snapshot", "apply", "verify"] and job["steps"][3]["status"] == "ok"
    assert job["result"]["evidence"].startswith("EV-")
    ev = api.get(f"/evidence/{job['result']['evidence']}/verify").json()
    assert ev["match"] is True


def test_secret_rotation_never_leaks_value(api, settings):
    from app.integrations.local_lab import LocalSecretStore
    job = api.run_workflow("rotate-service-secret", "kv/ledger/db-password")
    assert job["status"] == "succeeded"
    values = LocalSecretStore(__import__("pathlib").Path(settings.lab_runtime_dir)).all_values()
    from pathlib import Path
    blob = "".join(p.read_text() for p in Path(settings.evidence_dir).glob("*.json")) + str(api.get("/audit").json())
    assert values and not any(v in blob for v in values)
    r = api.post("/assessments").json()
    sec04 = api.get("/evaluations", params={"control_id": "SEC-04"}).json()["items"][0]
    assert sec04["status"] == "pass" and r["coverage"]["counts"]["fail"] >= 0


def test_restore_records_measured_time_and_counts(api):
    api.fault("dataset_missing")
    job = api.run_workflow("restore-dataset-from-backup", "fin-ledger-sample")
    assert job["result"]["records"] == 500 and job["result"]["restore_seconds"] >= 0


def test_release_requires_validated_recovery(api):
    assert api.run_workflow("quarantine-endpoint", "eng-ws-01")["status"] == "succeeded"
    api.fault("rogue_listener")
    r = api.plan("release-quarantine", "eng-ws-01")
    assert r.status_code == 422 and "END-04" in r.json()["error"]
