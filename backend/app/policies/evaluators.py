"""Deterministic control evaluators. Input: simulator state + assessment context. Output: per-subject results.

An evaluator returns "unknown" whenever its observation source is unavailable or the observation is missing.
It never returns "pass" without an observation that satisfies the expected condition.
"""
from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Result:
    subject: str
    status: str  # pass|fail|unknown|not_applicable
    reason: str
    observed: dict = field(default_factory=dict)


@dataclass
class Ctx:
    now: datetime
    findings: list[dict] = field(default_factory=list)
    exceptions: list[dict] = field(default_factory=list)
    evidence: list[dict] | None = None  # [{id, recorded_sha256, actual_sha256, age_days}]
    evidence_texts: list[str] | None = None
    secret_values: list[str] = field(default_factory=list)
    audit_chain_ok: bool | None = None


EVALUATORS: dict[str, Callable[[dict, Ctx, dict], list[Result]]] = {}
MIN_VERSIONS = {"openssl": (3, 0, 14)}
SECRET_PATTERNS = [re.compile(p) for p in (
    r"(?i)password\s*[=:]\s*\S+", r"-----BEGIN [A-Z ]*PRIVATE KEY-----", r"AKIA[0-9A-Z]{16}",
    r"(?i)(api[_-]?key|token)\s*[=:]\s*[A-Za-z0-9_\-]{12,}")]


def control(cid: str):
    def deco(fn):
        EVALUATORS[cid] = fn
        return fn
    return deco


def _v(s: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", s)[:3])


def _applicable_assets(state, spec):
    types = spec.get("applies_to") or []
    for a in state["assets"]:
        if a["lifecycle"] != "active":
            continue
        if types and a["asset_type"] not in types:
            continue
        yield a


def R(subject, ok, reason_ok, reason_fail, **obs):
    return Result(subject, "pass" if ok else "fail", reason_ok if ok else reason_fail, obs)


# ---------------- IAM ----------------
@control("IAM-01")
def iam01(s, c, spec):
    out = []
    for i in s["identities"]:
        if i["status"] != "active":
            out.append(Result(i["username"], "not_applicable", "identity not active"))
            continue
        ok = i.get("approved") and (i["kind"] != "service" or i.get("owner"))
        out.append(R(i["username"], ok, "approved identity with accountable owner",
                     "identity not approved or service identity lacks owner", approved=i.get("approved"), owner=i.get("owner")))
    return out


@control("IAM-02")
def iam02(s, c, spec):
    return [R(i["username"], i["sessions"] == 0, "disabled identity holds no sessions",
              f"disabled identity holds {i['sessions']} session(s)", sessions=i["sessions"])
            for i in s["identities"] if i["status"] == "disabled"]


@control("IAM-03")
def iam03(s, c, spec):
    out = []
    for i in s["identities"]:
        if i["kind"] != "admin" and "domain-admins" not in i["groups"]:
            continue
        if i.get("mfa") is None:
            out.append(Result(i["username"], "unknown", "MFA policy not observable"))
        else:
            out.append(R(i["username"], i["mfa"], "MFA required", "privileged account without MFA", mfa=i["mfa"]))
    return out


@control("IAM-04")
def iam04(s, c, spec):
    out = []
    for i in s["identities"]:
        if i["kind"] == "service" or i["status"] != "active":
            continue
        base = set(s["baseline_groups"][i["department"]])
        actual = set(i["groups"]) - {"domain-admins"}
        out.append(R(i["username"], actual == base, "groups match department baseline",
                     f"unexpected groups {sorted(actual - base)} / missing {sorted(base - actual)}", groups=sorted(i["groups"])))
    return out


@control("IAM-05")
def iam05(s, c, spec):
    out = []
    for g in s["grants"]:
        if not g["privileged"]:
            continue
        ok = bool(g.get("approval_ref")) and 0 < g["expires_in_days"] <= 90
        out.append(R(g["id"], ok, "approved, time-bound privileged grant",
                     "grant missing approval or expired/unbounded", approval_ref=g.get("approval_ref"), expires_in_days=g["expires_in_days"]))
    return out


@control("IAM-06")
def iam06(s, c, spec):
    out = []
    for i in s["identities"]:
        if i["kind"] == "service" or i["status"] != "active":
            continue
        d = i.get("last_login_days")
        if d is None:
            out.append(Result(i["username"], "unknown", "no login telemetry"))
        else:
            out.append(R(i["username"], d <= 30, f"last login {d}d ago", f"dormant: last login {d}d ago (>30)", last_login_days=d))
    return out


@control("IAM-07")
def iam07(s, c, spec):
    out = []
    for i in s["identities"]:
        if i["kind"] != "service":
            continue
        allowed = set(s["service_scope_allow"].get(i["username"], []))
        extra = sorted(set(i["scopes"]) - allowed)
        ok = bool(i.get("owner")) and not extra
        out.append(R(i["username"], ok, "owned and scoped", f"owner={i.get('owner')} excess scopes={extra}", scopes=i["scopes"]))
    return out


@control("IAM-08")
def iam08(s, c, spec):
    members = sorted(i["username"] for i in s["identities"] if "domain-admins" in i["groups"] and i["status"] == "active")
    extra = sorted(set(members) - set(s["approved_admins"]))
    return [R("group:domain-admins", not extra, "membership matches approved admins", f"unauthorized members: {extra}", members=members)]


@control("IAM-09")
def iam09(s, c, spec):
    out = []
    for i in s["identities"]:
        if i["status"] != "disabled":
            continue
        grants = [g["id"] for g in s["grants"] if g["identity"] == i["username"]]
        peers = [p["id"] for p in s["vpn_peers"] if p["identity"] == i["username"] and p["has_access"]]
        ok = i["sessions"] == 0 and not grants and not peers
        out.append(R(i["username"], ok, "no residual access", f"residual sessions={i['sessions']} grants={grants} peers={peers}"))
    return out


@control("IAM-10")
def iam10(s, c, spec):
    if c.audit_chain_ok is None:
        return [Result("environment", "unknown", "audit chain not verified in this run")]
    ok = s["admin_changes_audited"] and c.audit_chain_ok
    return [R("environment", ok, "admin auditing on and chain verified",
              f"auditing={s['admin_changes_audited']} chain_ok={c.audit_chain_ok}")]


# ---------------- NET ----------------
def _reach(s, src, dst, port):
    for r in s["network"]["rules"]:
        if r["src"] in (src, "*") and r["dst"] in (dst, "*") and r["port"] in (port, "*"):
            return r["action"] == "allow"
    return False


@control("NET-01")
def net01(s, c, spec):
    ok = not _reach(s, "user", "db", 5432)
    return [R("environment", ok, "user->db:5432 denied", "user zone can reach database zone on 5432")]


@control("NET-02")
def net02(s, c, spec):
    open_ = [p for p in (22, 443) if _reach(s, "user", "mgmt", p)]
    return [R("environment", not open_, "user->mgmt admin ports denied", f"user->mgmt reachable on {open_}")]


@control("NET-03")
def net03(s, c, spec):
    bad = [f"{z}:{p}" for z in ("user", "app", "db", "mgmt") for p in (22, 443, 3389, 5432) if _reach(s, "internet", z, p)]
    return [R("environment", not bad, "inbound from internet denied", f"inbound allowed to {bad}")]


@control("NET-04")
def net04(s, c, spec):
    ok = not _reach(s, "app", "internet", 443) and s["network"]["outbound_blocked"]
    return [R("environment", ok, "direct egress denied; proxy only", "direct app->internet egress allowed")]


@control("NET-05")
def net05(s, c, spec):
    out = []
    for a in _applicable_assets(s, spec):
        obs = s["network"]["api_clients_observed"].get(a["name"])
        if obs is None:
            out.append(Result(a["name"], "unknown", "no API access telemetry"))
            continue
        extra = sorted(set(obs) - set(s["network"]["api_clients_allowed"].get(a["name"], [])))
        out.append(R(a["name"], not extra, "only approved clients observed", f"unapproved clients: {extra}"))
    return out


def _cidr_subset(child, parents):
    import ipaddress
    c_ = ipaddress.ip_network(child)
    return any(c_.subnet_of(ipaddress.ip_network(p)) for p in parents)


@control("NET-06")
def net06(s, c, spec):
    out = []
    for p in s["vpn_peers"]:
        if p["revoked"]:
            continue
        bad = [x for x in p["allowed_ips"] if not _cidr_subset(x, p["policy_scope"])]
        out.append(R(p["id"], not bad, "peer scope within policy", f"peer allowed_ips exceed policy: {bad}"))
    return out


@control("NET-07")
def net07(s, c, spec):
    out = []
    for p in s["vpn_peers"]:
        if p["revoked"] or p["expires_in_days"] <= 0:
            out.append(R(p["id"], not p["has_access"], "expired/revoked peer has no access",
                         "expired or revoked peer still has access", expires_in_days=p["expires_in_days"], revoked=p["revoked"]))
        else:
            out.append(Result(p["id"], "not_applicable", "peer valid and unexpired"))
    return out


@control("NET-08")
def net08(s, c, spec):
    a = json.dumps(s["network"]["rules"], sort_keys=True)
    b = json.dumps(s["network"]["baseline_rules"], sort_keys=True)
    return [R("environment", a == b, "rules match approved baseline", "rule set drifted from baseline")]


@control("NET-09")
def net09(s, c, spec):
    open_ = [p for p in (22, 443, 9100) if _reach(s, "assess", "mgmt", p)]
    return [R("environment", not open_, "assessment zone isolated", f"assess->mgmt reachable on {open_}")]


@control("NET-10")
def net10(s, c, spec):
    if not s["sources_available"].get("suricata"):
        return [Result("environment", "unknown", "network sensor source unavailable")]
    age = s["network"]["sensor_last_report_s"]
    return [R("environment", age <= 300, f"sensor reported {age}s ago", f"sensor silent for {age}s (>300)")]


# ---------------- END ----------------
@control("END-01")
def end01(s, c, spec):
    return [R(a["name"], bool(a["os"]) and a["os_supported"], f"{a['os']} supported", f"OS {a['os']} unsupported or missing")
            for a in _applicable_assets(s, spec)]


@control("END-02")
def end02(s, c, spec):
    out = []
    for a in _applicable_assets(s, spec):
        if not s["sources_available"].get("wazuh"):
            out.append(Result(a["name"], "unknown", "endpoint monitoring source unavailable"))
        elif not a["agent"]["installed"] or a["agent"]["heartbeat_age_s"] is None:
            out.append(Result(a["name"], "fail", "no agent heartbeat observed"))
        else:
            h = a["agent"]["heartbeat_age_s"]
            out.append(R(a["name"], h <= 300, f"heartbeat {h}s", f"heartbeat stale {h}s (>300)", heartbeat_age_s=h))
    return out


@control("END-03")
def end03(s, c, spec):
    return [R(a["name"], "auditd" in a["packages"], "auditd present", "auditd package missing") for a in _applicable_assets(s, spec)]


@control("END-04")
def end04(s, c, spec):
    out = []
    for a in _applicable_assets(s, spec):
        extra = sorted(set(a["listeners"]) - set(a["approved_listeners"]))
        out.append(R(a["name"], not extra, "listeners approved", f"unapproved listeners {extra}", listeners=a["listeners"]))
    return out


@control("END-05")
def end05(s, c, spec):
    out = []
    for a in _applicable_assets(s, spec):
        r = a["remote_admin"]
        ok = not r["ssh_password_auth"] and not r["root_login"] and r["source_zone"] == "mgmt"
        out.append(R(a["name"], ok, "remote admin policy met", f"remote admin violates policy: {r}"))
    return out


@control("END-06")
def end06(s, c, spec):
    return [R(a["name"], sorted(a["local_admins"]) == sorted(a["approved_local_admins"]), "local admins match baseline",
              f"local admins {a['local_admins']} != {a['approved_local_admins']}") for a in _applicable_assets(s, spec)]


@control("END-07")
def end07(s, c, spec):
    return [R(a["name"], a["auditing_enabled"], "host auditing on", "host auditing disabled") for a in _applicable_assets(s, spec)]


@control("END-08")
def end08(s, c, spec):
    out = []
    for a in _applicable_assets(s, spec):
        if not a["approved_file_perms"]:
            out.append(Result(a["name"], "not_applicable", "no designated sensitive files"))
            continue
        bad = {p: a["file_perms"].get(p) for p, m in a["approved_file_perms"].items() if a["file_perms"].get(p) != m}
        out.append(R(a["name"], not bad, "file modes match policy", f"mode drift {bad}"))
    return out


@control("END-09")
def end09(s, c, spec):
    out = []
    for a in _applicable_assets(s, spec):
        low = [f"{p}={v}" for p, v in a["packages"].items() if p in MIN_VERSIONS and _v(v) < MIN_VERSIONS[p]]
        ok = a["package_updates_tracked"] and not low
        out.append(R(a["name"], ok, "updates tracked, no below-minimum packages", f"tracked={a['package_updates_tracked']} below-min={low}"))
    return out


@control("END-10")
def end10(s, c, spec):
    out = []
    for a in _applicable_assets(s, spec):
        if a["quarantined"]:
            ok = a["mgmt_path_open"] and a.get("network_isolated", False)
            out.append(R(a["name"], ok, "quarantined; isolated with management path", "quarantine incomplete or management path lost"))
        else:
            out.append(R(a["name"], a["mgmt_path_open"], "management path verified", "management path unavailable"))
    return out


# ---------------- VUL ----------------
def _open(f):
    return f["status"] in ("open", "in_remediation", "pending_verification", "reopened")


@control("VUL-01")
def vul01(s, c, spec):
    out = []
    for a in _applicable_assets(s, spec):
        if not s["sources_available"].get("greenbone"):
            out.append(Result(a["name"], "unknown", "vulnerability scanner source unavailable"))
        else:
            d = a["last_assessed_days"]
            out.append(R(a["name"], d <= 14, f"assessed {d}d ago", f"assessment stale ({d}d > 14)"))
    return out


TRIAGE_WINDOW_DAYS = 1


@control("VUL-02")
def vul02(s, c, spec):
    out = []
    for f in c.findings:
        if not _open(f) or f.get("priority") not in ("P1", "P2") or str(f.get("rule_id", "")).startswith("control:VUL-"):
            continue  # meta-findings about the finding store are excluded to avoid feedback loops
        fs = f.get("first_seen")
        if fs is not None and (c.now - fs).days < TRIAGE_WINDOW_DAYS:
            out.append(Result(f["id"], "not_applicable", "within triage window"))
            continue
        out.append(R(f["id"], bool(f.get("owner")), "owner assigned", f"high-risk finding without owner after {TRIAGE_WINDOW_DAYS}d triage window"))
    return out


@control("VUL-03")
def vul03(s, c, spec):
    seen, dup = {}, []
    for f in c.findings:
        if not _open(f):
            continue
        k = (f["asset_id"], f["rule_id"])
        if k in seen:
            dup.append(f"{f['id']}~{seen[k]}")
        seen[k] = f["id"]
    return [R("environment", not dup, f"{len(seen)} open findings unique", f"duplicates {dup}")]


@control("VUL-04")
def vul04(s, c, spec):
    return [R(f["id"], f.get("sla_due") is not None, "SLA documented", "critical finding lacks SLA")
            for f in c.findings if f["severity"] == "critical" and _open(f)]


@control("VUL-05")
def vul05(s, c, spec):
    out = []
    for f in c.findings:
        if not _open(f) or f.get("sla_due") is None:
            continue
        overdue = f["sla_due"] < c.now
        if overdue:
            out.append(R(f["id"], bool(f.get("escalated")), "overdue and escalated", "overdue finding not escalated"))
        else:
            out.append(Result(f["id"], "pass", "within SLA"))
    return out


@control("VUL-06")
def vul06(s, c, spec):
    return [R(f["id"], bool(f.get("verified_by_reassessment")), "closure verified by reassessment", "closed without reassessment")
            for f in c.findings if f["status"] == "closed"]


@control("VUL-07")
def vul07(s, c, spec):
    out = []
    for e in c.exceptions:
        if e["status"] != "active":
            continue
        ok = e["subject"] not in ("*", "") and bool(e.get("owner")) and e["expires_at"] > c.now
        out.append(R(e["id"], ok, "scoped, owned, unexpired", "exception expired, unowned or unscoped"))
    return out


@control("VUL-08")
def vul08(s, c, spec):
    out = []
    for f in c.findings:
        if f.get("epss") is None and f.get("kev") is None:
            continue
        ok = bool(f.get("enrichment_source"))
        out.append(R(f["id"], ok, "enrichment traceable", "EPSS/KEV value has no source reference"))
    return out


# ---------------- SEC ----------------
@control("SEC-01")
def sec01(s, c, spec):
    return [R(x["ref"], bool(x.get("owner")), "owned", "secret without owner") for x in s["secrets"]]


@control("SEC-02")
def sec02(s, c, spec):
    return [R(x["ref"], set(x["readers"]) <= set(x["allowed_readers"]), "readers least-privilege",
              f"excess readers {sorted(set(x['readers']) - set(x['allowed_readers']))}") for x in s["secrets"]]


@control("SEC-03")
def sec03(s, c, spec):
    out = []
    for x in s["secrets"]:
        d = x.get("rotation_due_days")
        if d is None:
            out.append(Result(x["ref"], "fail", "no rotation due date tracked"))
        else:
            out.append(R(x["ref"], d > 0, f"rotation due in {d}d", f"rotation overdue by {-d}d"))
    return out


@control("SEC-04")
def sec04(s, c, spec):
    if c.evidence_texts is None:
        return [Result("environment", "unknown", "evidence corpus not scanned in this run")]
    hits = 0
    for t in c.evidence_texts:
        if any(p.search(t) for p in SECRET_PATTERNS) or any(v and v in t for v in c.secret_values):
            hits += 1
    return [R("environment", hits == 0, f"{len(c.evidence_texts)} evidence items clean", f"{hits} evidence item(s) contain secret material")]


@control("SEC-05")
def sec05(s, c, spec):
    return [R(x["name"], x["days_remaining"] >= 30, f"{x['days_remaining']}d remaining", f"expires in {x['days_remaining']}d (<30)")
            for x in s["certs"] if not x["revoked"] and not x["obsolete"]]


@control("SEC-06")
def sec06(s, c, spec):
    return [R(x["name"], x["chain_valid"], "chain valid", "chain validation failed") for x in s["certs"] if not x["revoked"] and not x["obsolete"]]


@control("SEC-07")
def sec07(s, c, spec):
    return [R(x["name"], (not x["revoked"] and not x["obsolete"]) or x["registry_flagged"],
              "registry state consistent", "revoked/obsolete certificate not flagged") for x in s["certs"]]


@control("SEC-08")
def sec08(s, c, spec):
    d = s["dlp"]
    if not d["scanner_available"]:
        return [Result("environment", "unknown", "DLP scanner unavailable")]
    missed = [x["path"] for x in d["canary_locations"] if x["path"] not in d["authorized_locations"] and not x.get("detected")]
    return [R("environment", not missed, "all unauthorized canaries detected", f"undetected canaries at {missed}")]


# ---------------- APP ----------------
def _app(flag, ok_msg, fail_msg):
    def fn(s, c, spec):
        v = s["app"].get(flag)
        if v is None:
            return [Result("app", "unknown", f"{flag} not observed")]
        if flag == "admin_route_role":
            return [R("app", v == "admin", ok_msg, fail_msg)]
        return [R("app", bool(v), ok_msg, fail_msg)]
    return fn


EVALUATORS["APP-01"] = _app("auth_required", "unauthenticated requests rejected", "unauthenticated request accepted")
EVALUATORS["APP-02"] = _app("cross_dept_denied", "cross-department access denied", "cross-department access allowed")
EVALUATORS["APP-03"] = _app("admin_route_role", "admin route requires admin", "admin route reachable without admin role")
EVALUATORS["APP-04"] = _app("input_validation", "malformed input rejected", "malformed input accepted")
EVALUATORS["APP-05"] = _app("events_forwarded", "events forwarded", "security events not forwarded")
EVALUATORS["APP-06"] = _app("dependency_findings_tracked", "SCA findings tracked", "SCA findings untracked")


# ---------------- OPS ----------------
@control("OPS-01")
def ops01(s, c, spec):
    return [R(b["id"], b["age_hours"] <= 24, f"backup age {b['age_hours']}h", f"backup age {b['age_hours']}h (>24)") for b in s["backups"]]


@control("OPS-02")
def ops02(s, c, spec):
    return [R(b["id"], b["restore_verified"], "restore verified", "restore never verified") for b in s["backups"]]


@control("OPS-03")
def ops03(s, c, spec):
    if not c.evidence:
        return [Result("environment", "unknown", "no evidence records to verify")]
    bad = [e["id"] for e in c.evidence if e["recorded_sha256"] != e["actual_sha256"] or e["age_days"] > s["evidence_max_age_days"]]
    return [R("environment", not bad, f"{len(c.evidence)} evidence items fresh and hash-verified", f"stale or tampered evidence {bad}")]


@control("OPS-04")
def ops04(s, c, spec):
    return [R("environment", s["config_baseline_versioned"], "baseline versioned", "baseline not under version control")]


@control("OPS-05")
def ops05(s, c, spec):
    return [R(a["name"], a["config_version"] == a["approved_config_version"], "config matches approved version",
              f"running {a['config_version']} != approved {a['approved_config_version']}") for a in _applicable_assets(s, spec)]


def _changes(s, pred):
    return [x for x in s["change_log"] if pred(x)]


@control("OPS-06")
def ops06(s, c, spec):
    ex = _changes(s, lambda x: x["status"] in ("succeeded", "failed", "rolled_back"))
    if not ex:
        return [Result("environment", "not_applicable", "no executed changes")]
    bad = [x["id"] for x in ex if not x.get("approval_id")]
    return [R("environment", not bad, f"{len(ex)} changes approved", f"unapproved changes {bad}")]


@control("OPS-07")
def ops07(s, c, spec):
    ex = _changes(s, lambda x: x["status"] in ("succeeded",))
    if not ex:
        return [Result("environment", "not_applicable", "no completed changes")]
    bad = [x["id"] for x in ex if not x.get("verified")]
    return [R("environment", not bad, f"{len(ex)} changes verified", f"unverified changes {bad}")]


@control("OPS-08")
def ops08(s, c, spec):
    ex = _changes(s, lambda x: x["status"] in ("failed", "rolled_back"))
    if not ex:
        return [Result("environment", "not_applicable", "no failed changes")]
    bad = [x["id"] for x in ex if not (x.get("rollback_outcome") or x.get("escalated"))]
    return [R("environment", not bad, "failed changes resolved", f"failed changes without outcome {bad}")]
