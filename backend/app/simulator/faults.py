"""Named, deterministic fault injectors for the simulation profile (lab use only).

Each fault mutates simulator state and/or the assessment context. Faults are the only way the simulator
introduces failures; controls then *observe* the resulting state.
"""
from __future__ import annotations

from datetime import timedelta


def _asset(s, name):
    return next(a for a in s["assets"] if a["name"] == name)


def _idn(s, name):
    return next(i for i in s["identities"] if i["username"] == name)


def _rule(s, src, dst, port, action="allow", rid="DRIFT"):
    s["network"]["rules"].insert(0, {"id": rid, "src": src, "dst": dst, "port": port, "action": action})


def _f(c, fid):
    return next(f for f in c.findings if f["id"] == fid)


FAULTS = {
    "add_unapproved_identity": lambda s, c: s["identities"].append(
        {"id": "IDN-099", "username": "u.shadow", "kind": "human", "department": "Finance", "owner": None, "status": "active",
         "groups": ["dept-finance"], "mfa": False, "last_login_days": 0, "sessions": 1, "approved": False, "scopes": []}),
    "identity_unapproved": lambda s, c: _idn(s, "u.temp-contractor").update(approved=False),
    "disabled_user_session": lambda s, c: _idn(s, "u.former").update(sessions=2),
    "admin_mfa_off": lambda s, c: _idn(s, "it-admin-01").update(mfa=False),
    "group_drift": lambda s, c: _idn(s, "u.jo")["groups"].append("dept-hr"),
    "grant_expired": lambda s, c: next(g for g in s["grants"] if g["id"] == "GRT-002").update(expires_in_days=-1),
    "make_dormant": lambda s, c: _idn(s, "u.lin").update(last_login_days=75),
    "service_scope_creep": lambda s, c: _idn(s, "svc-ci")["scopes"].append("db:fin-db-01:rw"),
    "unauthorized_admin": lambda s, c: _idn(s, "u.lin")["groups"].append("domain-admins"),
    "offboard_leftover_grant": lambda s, c: s["grants"].append(
        {"id": "GRT-099", "identity": "u.former", "resource": "hr-db-01", "privileged": True, "approval_ref": "CHG-0900", "expires_in_days": 10}),
    "admin_audit_off": lambda s, c: s.update(admin_changes_audited=False),
    "user_to_db_allow": lambda s, c: _rule(s, "user", "db", 5432),
    "user_to_mgmt_allow": lambda s, c: _rule(s, "user", "mgmt", 443),
    "inbound_allow": lambda s, c: _rule(s, "internet", "app", 22),
    "outbound_allow": lambda s, c: (_rule(s, "app", "internet", "*"), s["network"].update(outbound_blocked=False)),
    "api_unapproved_client": lambda s, c: s["network"]["api_clients_observed"]["fin-ledger-api"].append("eng-ws-01"),
    "peer_scope_wide": lambda s, c: next(p for p in s["vpn_peers"] if p["id"] == "PEER-ada")["allowed_ips"].append("10.30.0.0/16"),
    "peer_expired_active": lambda s, c: next(p for p in s["vpn_peers"] if p["id"] == "PEER-old").update(has_access=True),
    "peer_omar_expired": lambda s, c: next(p for p in s["vpn_peers"] if p["id"] == "PEER-omar").update(expires_in_days=-1),
    "rule_drift": lambda s, c: _rule(s, "user", "app", 8080),
    "assess_to_mgmt_allow": lambda s, c: _rule(s, "assess", "mgmt", "*"),
    "sensor_stale": lambda s, c: s["network"].update(sensor_last_report_s=3600),
    "os_unsupported": lambda s, c: _asset(s, "eng-ws-02").update(os="Ubuntu 18.04", os_supported=False),
    "agent_stopped": lambda s, c: (_asset(s, "eng-ws-01").update(_agent_stopped=True),
                                   _asset(s, "eng-ws-01")["agent"].update(heartbeat_age_s=7200)),
    "auditd_missing": lambda s, c: _asset(s, "hr-db-01")["packages"].pop("auditd"),
    "rogue_listener": lambda s, c: _asset(s, "eng-ws-01")["listeners"].append(4444),
    "ssh_root_login": lambda s, c: _asset(s, "ops-scada-gw")["remote_admin"].update(root_login=True),
    "local_admin_drift": lambda s, c: _asset(s, "eng-build-01")["local_admins"].append("u.lin"),
    "auditing_off": lambda s, c: _asset(s, "hr-db-01").update(auditing_enabled=False),
    "file_perm_drift": lambda s, c: _asset(s, "eng-build-01")["file_perms"].update({"/etc/build/signing.conf": "0644"}),
    "outdated_openssl": lambda s, c: _asset(s, "fin-db-01")["packages"].update(openssl="3.0.2"),
    "quarantine_broken_mgmt": lambda s, c: _asset(s, "eng-ws-01").update(quarantined=True, network_isolated=True, mgmt_path_open=False),
    "assessment_stale": lambda s, c: _asset(s, "hr-portal").update(last_assessed_days=45),
    "finding_no_owner": lambda s, c: _f(c, "F-001").update(owner=None),
    "finding_duplicate": lambda s, c: c.findings.append({**_f(c, "F-001"), "id": "F-001b", "source": "nuclei"}),
    "critical_no_sla": lambda s, c: _f(c, "F-002").update(sla_due=None),
    "finding_overdue": lambda s, c: _f(c, "F-001").update(sla_due=c.now - timedelta(days=2), escalated=False),
    "closed_unverified": lambda s, c: _f(c, "F-003").update(verified_by_reassessment=False),
    "exception_expired": lambda s, c: next(e for e in c.exceptions if e["id"] == "EXC-001").update(expires_at=c.now - timedelta(days=1)),
    "epss_no_source": lambda s, c: _f(c, "F-002").update(epss=0.91, enrichment_source=None),
    "secret_no_owner": lambda s, c: s["secrets"][0].update(owner=None),
    "secret_extra_reader": lambda s, c: s["secrets"][0]["readers"].append("svc-ci"),
    "secret_rotation_overdue": lambda s, c: s["secrets"][1].update(rotation_due_days=-5),
    "evidence_secret_leak": lambda s, c: (c.evidence_texts or []).append("db connect password=Hunter2-lab-value"),
    "cert_expiring": lambda s, c: s["certs"][0].update(days_remaining=10),
    "cert_chain_broken": lambda s, c: s["certs"][1].update(chain_valid=False),
    "cert_revoked_unflagged": lambda s, c: s["certs"][0].update(revoked=True, registry_flagged=False),
    "canary_undetected": lambda s, c: s["dlp"]["canary_locations"].append({"path": "/srv/share/public", "detected": False}),
    "app_auth_off": lambda s, c: s["app"].update(auth_required=False),
    "app_cross_dept": lambda s, c: s["app"].update(cross_dept_denied=False),
    "app_admin_open": lambda s, c: s["app"].update(admin_route_role="analyst"),
    "app_input_unvalidated": lambda s, c: s["app"].update(input_validation=False),
    "app_events_dropped": lambda s, c: s["app"].update(events_forwarded=False),
    "app_sca_untracked": lambda s, c: s["app"].update(dependency_findings_tracked=False),
    "backup_stale": lambda s, c: s["backups"][0].update(age_hours=72),
    "restore_unverified": lambda s, c: s["backups"][1].update(restore_verified=False),
    "evidence_hash_mismatch": lambda s, c: c.evidence and c.evidence[0].update(actual_sha256="0" * 64),
    "baseline_unversioned": lambda s, c: s.update(config_baseline_versioned=False),
    "config_drift": lambda s, c: _asset(s, "hr-portal").update(config_version="v3-local-edit"),
    "change_unapproved": lambda s, c: s["change_log"].append({"id": "CHG-X1", "approval_id": None, "status": "succeeded", "verified": True}),
    "change_unverified": lambda s, c: s["change_log"].append({"id": "CHG-X2", "approval_id": "APR-x", "status": "succeeded", "verified": False}),
    "failed_change_no_outcome": lambda s, c: s["change_log"].append({"id": "CHG-X3", "approval_id": "APR-y", "status": "failed", "verified": False}),
    # scenario helpers
    "unowned_asset": lambda s, c: _asset(s, "ops-legacy-nas").update(owner=None),
    "dataset_missing": lambda s, c: s["datasets"]["fin-ledger-sample"].update(present=False),
    "wazuh_unavailable": lambda s, c: s["sources_available"].update(wazuh=False),
}


def apply_fault(name: str, state: dict, ctx=None) -> None:
    if name not in FAULTS:
        raise KeyError(f"unknown fault {name}")
    FAULTS[name](state, ctx)
