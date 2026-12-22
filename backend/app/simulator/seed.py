"""Deterministic synthetic enterprise ("Northwind Fabrication" — fictional). All names are invented."""
from __future__ import annotations

import copy
import hashlib
import json

SIM_EPOCH = "2026-12-01T09:00:00+00:00"
DEPARTMENTS = ["Engineering", "IT-Security", "Finance", "HR", "Operations"]

# zone -> allowed destination zones/ports (default deny everything else)
ZONE_POLICY = [
    {"id": "R1", "src": "user", "dst": "app", "port": 443, "action": "allow"},
    {"id": "R2", "src": "app", "dst": "db", "port": 5432, "action": "allow"},
    {"id": "R3", "src": "mgmt", "dst": "*", "port": 22, "action": "allow"},
    {"id": "R4", "src": "mgmt", "dst": "*", "port": 9100, "action": "allow"},
    {"id": "R5", "src": "vpn", "dst": "app", "port": 443, "action": "allow"},
    {"id": "R6", "src": "app", "dst": "egress-proxy", "port": 3128, "action": "allow"},
    {"id": "R99", "src": "*", "dst": "*", "port": "*", "action": "deny"},
]


ZONE_NET = {"user": "10.10.0", "app": "10.20.0", "db": "10.30.0", "mgmt": "10.50.0", "assess": "10.60.0", "dmz": "10.70.0"}


def _a(i, name, typ, dept, owner, crit, zone, os_, env="prod", **kw):
    base = {"ip": f"{ZONE_NET[zone]}.{10 + i}", "hostname": f"{name}.lab.internal",
        "id": f"AST-{i:03d}", "external_id": f"nwf:{name}", "name": name, "asset_type": typ,
        "department": dept, "owner": owner, "criticality": crit, "zone": zone, "os": os_,
        "environment": env, "lifecycle": "active", "runtime_class": "SIMULATED",
        "agent": {"installed": typ in ("workstation", "server", "database"), "heartbeat_age_s": 60, "version": "4.9.2"},
        "packages": {"openssl": "3.0.15", "auditd": "3.1.2"} if typ in ("workstation", "server", "database") else {},
        "package_updates_tracked": True,
        "listeners": [], "approved_listeners": [],
        "local_admins": ["it-admin-01"], "approved_local_admins": ["it-admin-01"],
        "auditing_enabled": True,
        "file_perms": {}, "approved_file_perms": {},
        "remote_admin": {"ssh_password_auth": False, "root_login": False, "source_zone": "mgmt"},
        "quarantined": False, "mgmt_path_open": True,
        "config_version": "v3", "approved_config_version": "v3",
        "last_assessed_days": 3, "os_supported": True,
    }
    base.update(kw)
    return base


def _assets():
    A = []
    A.append(_a(1, "eng-ws-01", "workstation", "Engineering", "u.ada", 2, "user", "Ubuntu 24.04", listeners=[22], approved_listeners=[22]))
    A.append(_a(2, "eng-ws-02", "workstation", "Engineering", "u.lin", 2, "user", "Ubuntu 24.04", listeners=[22], approved_listeners=[22]))
    A.append(_a(3, "eng-build-01", "server", "Engineering", "u.ada", 4, "app", "Debian 12", listeners=[22, 8080], approved_listeners=[22, 8080],
                file_perms={"/etc/build/signing.conf": "0600"}, approved_file_perms={"/etc/build/signing.conf": "0600"}))
    A.append(_a(4, "eng-git-01", "server", "Engineering", "u.lin", 5, "app", "Debian 12", listeners=[22, 443], approved_listeners=[22, 443]))
    A.append(_a(5, "fin-ws-01", "workstation", "Finance", "u.omar", 2, "user", "Windows 11 23H2"))
    A.append(_a(6, "fin-ledger-api", "api", "Finance", "u.omar", 5, "app", None, listeners=[443], approved_listeners=[443]))
    A.append(_a(7, "fin-db-01", "database", "Finance", "u.omar", 5, "db", "Rocky Linux 9", listeners=[5432], approved_listeners=[5432],
                file_perms={"/var/lib/pgsql/data/pg_hba.conf": "0600"}, approved_file_perms={"/var/lib/pgsql/data/pg_hba.conf": "0600"}))
    A.append(_a(8, "hr-ws-01", "workstation", "HR", "u.mira", 2, "user", "Windows 11 23H2"))
    A.append(_a(9, "hr-portal", "api", "HR", "u.mira", 4, "app", None, listeners=[443], approved_listeners=[443]))
    A.append(_a(10, "hr-db-01", "database", "HR", "u.mira", 5, "db", "Rocky Linux 9", listeners=[5432], approved_listeners=[5432]))
    A.append(_a(11, "ops-ws-01", "workstation", "Operations", "u.tariq", 2, "user", "Ubuntu 24.04"))
    A.append(_a(12, "ops-scada-gw", "server", "Operations", "u.tariq", 4, "app", "Debian 12", listeners=[22, 502], approved_listeners=[22, 502]))
    A.append(_a(13, "sec-siem-01", "server", "IT-Security", "u.sam", 5, "mgmt", "Ubuntu 24.04", listeners=[22, 1514, 55000], approved_listeners=[22, 1514, 55000]))
    A.append(_a(14, "sec-bastion-01", "server", "IT-Security", "u.sam", 5, "mgmt", "Debian 12", listeners=[22], approved_listeners=[22]))
    A.append(_a(15, "net-fw-01", "network_device", "IT-Security", "u.sam", 5, "mgmt", "OPNsense 25.1", listeners=[443], approved_listeners=[443]))
    A.append(_a(16, "net-vpn-gw", "vpn_gateway", "IT-Security", "u.sam", 4, "dmz", "Debian 12", listeners=[51820], approved_listeners=[51820]))
    A.append(_a(17, "net-ids-01", "sensor", "IT-Security", "u.sam", 3, "mgmt", "Debian 12"))
    A.append(_a(18, "idp-01", "server", "IT-Security", "u.sam", 5, "mgmt", "Debian 12", listeners=[8443], approved_listeners=[8443]))
    A.append(_a(19, "assess-scanner-01", "server", "IT-Security", "u.sam", 3, "assess", "Debian 12"))
    A.append(_a(20, "backup-01", "server", "IT-Security", "u.sam", 4, "mgmt", "Debian 12", listeners=[22], approved_listeners=[22]))
    A.append(_a(21, "ops-legacy-nas", "server", "Operations", None, 3, "app", "Debian 12", listeners=[22, 445], approved_listeners=[22, 445]))
    A.append(_a(22, "cf-control-plane", "service", "IT-Security", "u.sam", 5, "mgmt", None, runtime_class="LIVE_LOCAL",
                listeners=[8000], approved_listeners=[8000]))
    return A


def _identities():
    ids = []
    def u(i, name, dept, kind="human", groups=None, **kw):
        d = {"id": f"IDN-{i:03d}", "username": name, "kind": kind, "department": dept, "owner": kw.pop("owner", None),
             "status": "active", "groups": groups or [f"dept-{dept.lower()}"], "mfa": kind != "service",
             "last_login_days": 2, "sessions": 1, "approved": True, "scopes": kw.pop("scopes", [])}
        d.update(kw)
        return d
    ids += [u(1, "u.ada", "Engineering"), u(2, "u.lin", "Engineering"), u(3, "u.omar", "Finance"),
          u(4, "u.mira", "HR"), u(5, "u.tariq", "Operations"), u(6, "u.sam", "IT-Security"),
          u(7, "u.jo", "Finance"), u(8, "u.kei", "HR"),
          u(9, "it-admin-01", "IT-Security", kind="admin", groups=["dept-it-security", "domain-admins"]),
          u(10, "u.grace", "Engineering", last_login_days=40),
          u(11, "svc-backup", "IT-Security", kind="service", groups=["svc"], owner="u.sam", scopes=["backup:write"]),
          u(12, "svc-ledger", "Finance", kind="service", groups=["svc"], owner="u.omar", scopes=["db:fin-db-01:rw"]),
          u(13, "svc-ci", "Engineering", kind="service", groups=["svc"], owner="u.ada", scopes=["repo:read", "artifact:write"]),
          u(14, "u.temp-contractor", "Operations", last_login_days=1),
          u(15, "u.former", "HR", status="disabled", sessions=0, last_login_days=90)]
    return ids


BASELINE_GROUPS = {"Engineering": ["dept-engineering"], "Finance": ["dept-finance"], "HR": ["dept-hr"],
                   "Operations": ["dept-operations"], "IT-Security": ["dept-it-security"]}
APPROVED_ADMINS = ["it-admin-01"]
SERVICE_SCOPE_ALLOW = {"svc-backup": ["backup:write"], "svc-ledger": ["db:fin-db-01:rw"], "svc-ci": ["repo:read", "artifact:write"]}


def build_seed() -> dict:
    s = {
        "seed_version": "2026.12.1", "clock": SIM_EPOCH, "tick": 0,
        "departments": DEPARTMENTS, "assets": _assets(), "identities": _identities(),
        "baseline_groups": BASELINE_GROUPS, "approved_admins": APPROVED_ADMINS,
        "service_scope_allow": SERVICE_SCOPE_ALLOW,
        "grants": [
            {"id": "GRT-001", "identity": "it-admin-01", "resource": "net-fw-01", "privileged": True, "approval_ref": "CHG-1001", "expires_in_days": 30},
            {"id": "GRT-002", "identity": "u.ada", "resource": "eng-build-01", "privileged": True, "approval_ref": "CHG-1002", "expires_in_days": 5},
        ],
        "network": {"zones": ["user", "app", "db", "mgmt", "assess", "dmz", "vpn"], "rules": copy.deepcopy(ZONE_POLICY),
                    "baseline_rules": copy.deepcopy(ZONE_POLICY), "sensor_last_report_s": 30,
                    "outbound_blocked": True, "api_clients_allowed": {"fin-ledger-api": ["hr-portal"], "hr-portal": []},
                    "api_clients_observed": {"fin-ledger-api": ["hr-portal"], "hr-portal": []}},
        "vpn_peers": [
            {"id": "PEER-ada", "identity": "u.ada", "allowed_ips": ["10.40.0.0/24"], "policy_scope": ["10.40.0.0/24"], "expires_in_days": 60, "revoked": False, "has_access": True},
            {"id": "PEER-omar", "identity": "u.omar", "allowed_ips": ["10.40.0.0/24"], "policy_scope": ["10.40.0.0/24"], "expires_in_days": 20, "revoked": False, "has_access": True},
            {"id": "PEER-old", "identity": "u.former", "allowed_ips": ["10.40.0.0/24"], "policy_scope": ["10.40.0.0/24"], "expires_in_days": -3, "revoked": True, "has_access": False},
        ],
        "secrets": [
            {"ref": "kv/ledger/db-password", "owner": "u.omar", "readers": ["svc-ledger"], "allowed_readers": ["svc-ledger"],
             "rotation_due_days": 45, "version": 3, "consumers": ["fin-ledger-api"]},
            {"ref": "kv/ci/registry-token", "owner": "u.ada", "readers": ["svc-ci"], "allowed_readers": ["svc-ci"], "rotation_due_days": 60, "version": 1, "consumers": ["eng-build-01"]},
        ],
        "certs": [
            {"name": "hr-portal.lab.internal", "asset": "AST-009", "days_remaining": 120, "revoked": False, "chain_valid": True, "obsolete": False, "registry_flagged": False},
            {"name": "fin-ledger-api.lab.internal", "asset": "AST-006", "days_remaining": 200, "revoked": False, "chain_valid": True, "obsolete": False, "registry_flagged": False},
            {"name": "legacy-vpn.lab.internal", "asset": "AST-016", "days_remaining": 0, "revoked": True, "chain_valid": False, "obsolete": True, "registry_flagged": True},
        ],
        "backups": [{"id": "BKP-fin-db-01", "asset": "AST-007", "age_hours": 10, "restore_verified": True},
                    {"id": "BKP-hr-db-01", "asset": "AST-010", "age_hours": 12, "restore_verified": True}],
        "app": {"auth_required": True, "cross_dept_denied": True, "admin_route_role": "admin", "input_validation": True,
                "events_forwarded": True, "dependency_findings_tracked": True},
        "dlp": {"canary_locations": [], "authorized_locations": ["/srv/hr/secure"], "scanner_available": True},
        "datasets": {"fin-ledger-sample": {"records": 500, "sha256": None, "present": True}},
        "change_log": [{"id": "CHG-1001", "approval_id": "APR-hist-1", "status": "succeeded", "verified": True},
                       {"id": "CHG-1003", "approval_id": "APR-hist-2", "status": "failed", "verified": True, "rollback_outcome": "rolled_back"}],
        "config_baseline_versioned": True,
        "admin_changes_audited": True,
        "evidence_max_age_days": 7,
        "sources_available": {"wazuh": True, "suricata": True, "greenbone": True, "openscap": True},
    }
    return s


def state_hash(state: dict) -> str:
    return hashlib.sha256(json.dumps(state, sort_keys=True).encode()).hexdigest()
