"""The 18 remediation workflows. Each defines scope, impact, prerequisites, dry-run changes, apply,
independent postcondition (policy engine re-check), and rollback/compensation."""
from __future__ import annotations

import copy

from sqlalchemy import select

from ..models import Finding, PolicyException
from .base import PrereqError, Workflow


def _diff(before: dict, after: dict, keys) -> list[dict]:
    return [{"field": k, "from": before.get(k), "to": after.get(k)} for k in keys if before.get(k) != after.get(k)]


class AssetFieldWorkflow(Workflow):
    """Restores fields of an asset to approved values."""
    fields: list[str] = []

    def desired(self, ctx, asset, params) -> dict:
        raise NotImplementedError

    def snapshot(self, ctx, target, params):
        return copy.deepcopy(ctx.env.asset(target))

    def changes(self, ctx, target, params):
        a = ctx.env.asset(target)
        return _diff(a, {**a, **self.desired(ctx, a, params)}, self.fields)

    def apply(self, ctx, target, params):
        a = ctx.env.asset(target)
        a.update(copy.deepcopy(self.desired(ctx, a, params)))
        return {"applied": self.fields}

    def rollback(self, ctx, target, params, before):
        a = ctx.env.asset(target)
        a.clear()
        a.update(copy.deepcopy(before))
        return {"restored": "asset snapshot"}


# 1
class ReconcileAssetOwner(AssetFieldWorkflow):
    name, title, risk_tier, pre_approved = "reconcile-asset-owner", "Reconcile unowned asset with approved owner", "low", True
    fields = ["owner"]
    impact = "metadata only; no service impact"

    def prerequisites(self, ctx, target, params):
        a = ctx.env.asset(target)
        owner = params.get("owner")
        try:
            i = ctx.env.identity(owner)
        except KeyError as e:
            raise PrereqError(f"owner {owner!r} is not a known identity") from e
        if i["status"] != "active" or i["kind"] == "service":
            raise PrereqError("owner must be an active human identity")
        if i["department"] != a["department"]:
            raise PrereqError("owner must belong to the asset's department")

    def desired(self, ctx, a, params):
        return {"owner": params["owner"]}

    def postcondition(self, ctx, target, params):
        a = ctx.env.asset(target)
        ok = a.get("owner") == params["owner"] and ctx.env.identity(a["owner"])["status"] == "active"
        return ok, "owner verified against directory" if ok else "owner not set/valid"


class IdentityWorkflow(Workflow):
    target_kind = "identity"

    def department(self, ctx, target):
        return ctx.env.identity(target)["department"]

    def verify_subject(self, ctx, target, params):
        return ctx.env.identity(target)["username"]

    def snapshot(self, ctx, target, params):
        u = ctx.env.identity(target)["username"]
        return {"identity": copy.deepcopy(ctx.env.identity(target)),
                "grants": copy.deepcopy([g for g in ctx.env.state["grants"] if g["identity"] == u]),
                "peers": copy.deepcopy([p for p in ctx.env.state["vpn_peers"] if p["identity"] == u])}


# 2
class DisableIdentity(IdentityWorkflow):
    name, title, risk_tier = "disable-identity", "Disable unauthorized or dormant identity", "medium"
    verify_controls = ["IAM-02", "IAM-09"]
    impact = "user loses access; sessions terminated"

    def prerequisites(self, ctx, target, params):
        i = ctx.env.identity(target)
        if i["kind"] == "admin" and i["username"] in ctx.env.state["approved_admins"]:
            raise PrereqError("approved administrator cannot be disabled by this workflow")
        if i["status"] != "active":
            raise PrereqError("identity is not active")

    def changes(self, ctx, target, params):
        i = ctx.env.identity(target)
        return [{"field": "status", "from": i["status"], "to": "disabled"}, {"field": "sessions", "from": i["sessions"], "to": 0}]

    def apply(self, ctx, target, params):
        i = ctx.env.identity(target)
        i.update(status="disabled", sessions=0)
        ctx.env.state["grants"] = [g for g in ctx.env.state["grants"] if g["identity"] != i["username"]]
        for p in ctx.env.state["vpn_peers"]:
            if p["identity"] == i["username"]:
                p["has_access"] = False
        return {"disabled": i["username"]}

    def rollback(self, ctx, target, params, before):
        i = ctx.env.identity(target)
        i.update(status=before["identity"]["status"], sessions=0)  # sessions are not resurrected
        ctx.env.state["grants"] += before["grants"]
        for p in ctx.env.state["vpn_peers"]:
            for bp in before["peers"]:
                if p["id"] == bp["id"]:
                    p["has_access"] = bp["has_access"]
        return {"re-enabled": i["username"], "note": "sessions not restored; user must re-authenticate"}


# 3
class RemovePrivilegedMembership(IdentityWorkflow):
    name, title, risk_tier = "remove-privileged-membership", "Remove unauthorized privileged/out-of-baseline groups", "medium"
    verify_controls = ["IAM-04"]

    def _target_groups(self, ctx, i):
        base = set(ctx.env.state["baseline_groups"][i["department"]])
        keep = base | ({"domain-admins"} if i["username"] in ctx.env.state["approved_admins"] else set())
        return sorted(g for g in i["groups"] if g in keep) or sorted(base)

    def changes(self, ctx, target, params):
        i = ctx.env.identity(target)
        return [{"field": "groups", "from": i["groups"], "to": self._target_groups(ctx, i)}]

    def apply(self, ctx, target, params):
        i = ctx.env.identity(target)
        i["groups"] = self._target_groups(ctx, i)
        return {"groups": i["groups"]}

    def postcondition(self, ctx, target, params):
        ok, msg = super().postcondition(ctx, target, params)
        from ..jobs.context import build_ctx
        from ..policies.engine import evaluate
        r = evaluate(ctx.env.state, build_ctx(ctx.db, ctx.env, ctx.lab), ["IAM-08"])[0]
        return ok and r["status"] == "pass", f"{msg}; IAM-08={r['status']}"

    def rollback(self, ctx, target, params, before):
        ctx.env.identity(target)["groups"] = before["identity"]["groups"]
        return {"restored_groups": before["identity"]["groups"]}


# 4
class RevokeIdentitySessions(DisableIdentity):
    name, title, risk_tier = "revoke-identity-sessions", "Revoke sessions and grants (compromised identity)", "high"
    reversible = False
    rollback_strategy = "none: revoked credentials are not resurrected; recovery requires approved credential reissue"
    verify_controls = ["IAM-02", "IAM-09"]
    impact = "identity suspended; all sessions, privileged grants and VPN access revoked"

    def prerequisites(self, ctx, target, params):
        if ctx.env.identity(target)["status"] not in ("active", "disabled"):
            raise PrereqError("unexpected identity status")

    def rollback(self, ctx, target, params, before):
        raise NotImplementedError("irreversible")


# 5
class RemoveExpiredVpnPeer(Workflow):
    name, title, risk_tier, pre_approved = "remove-expired-vpn-peer", "Remove expired VPN peer", "low", True
    target_kind = "peer"
    reversible = False
    rollback_strategy = "none: re-enabling an expired peer violates policy; issue a new peer via request"
    verify_controls = ["NET-07"]

    def department(self, ctx, target):
        p = ctx.env.find("vpn_peers", target)
        return ctx.env.identity(p["identity"])["department"]

    def verify_subject(self, ctx, target, params):
        return target

    def prerequisites(self, ctx, target, params):
        p = ctx.env.find("vpn_peers", target)
        if p["expires_in_days"] > 0 and not p["revoked"]:
            raise PrereqError("peer is not expired or revoked")

    def snapshot(self, ctx, target, params):
        return copy.deepcopy(ctx.env.find("vpn_peers", target))

    def changes(self, ctx, target, params):
        p = ctx.env.find("vpn_peers", target)
        return [{"field": "has_access", "from": p["has_access"], "to": False}, {"field": "revoked", "from": p["revoked"], "to": True}]

    def apply(self, ctx, target, params):
        ctx.env.find("vpn_peers", target).update(has_access=False, revoked=True)
        return {"peer": target}

    def rollback(self, ctx, target, params, before):
        raise NotImplementedError("irreversible")


# 6
class RestoreFirewallPolicy(Workflow):
    name, title, risk_tier = "restore-firewall-policy", "Restore approved zone/firewall policy", "high"
    target_kind = "environment"
    verify_controls = ["NET-01", "NET-02", "NET-03", "NET-04", "NET-08", "NET-09"]
    safety_scope = "isolated lab ruleset (simulated OPNsense/nftables); host firewall never touched"

    def department(self, ctx, target):
        return "IT-Security"

    def verify_subject(self, ctx, target, params):
        return None

    def snapshot(self, ctx, target, params):
        return copy.deepcopy(ctx.env.state["network"])

    def changes(self, ctx, target, params):
        n = ctx.env.state["network"]
        cur = {r["id"] + str(r["port"]) + r["src"] + r["dst"] for r in n["rules"]}
        base = {r["id"] + str(r["port"]) + r["src"] + r["dst"] for r in n["baseline_rules"]}
        return [{"field": "rules.remove", "items": sorted(cur - base)}, {"field": "rules.add", "items": sorted(base - cur)}]

    def apply(self, ctx, target, params):
        n = ctx.env.state["network"]
        n["rules"] = copy.deepcopy(n["baseline_rules"])
        n["outbound_blocked"] = True
        return {"rules": len(n["rules"])}

    def rollback(self, ctx, target, params, before):
        ctx.env.state["network"] = copy.deepcopy(before)
        return {"restored": "previous ruleset"}


# 7
class QuarantineEndpoint(AssetFieldWorkflow):
    name, title, risk_tier = "quarantine-endpoint", "Quarantine endpoint preserving management path", "high"
    fields = ["quarantined", "network_isolated", "mgmt_path_open"]
    verify_controls = ["END-10"]
    impact = "endpoint isolated from user/app networks; management zone access retained"

    def prerequisites(self, ctx, target, params):
        if ctx.env.asset(target)["asset_type"] not in ("workstation", "server"):
            raise PrereqError("only workstations/servers can be quarantined")

    def desired(self, ctx, a, params):
        return {"quarantined": True, "network_isolated": True, "mgmt_path_open": True}


# 8
class ReleaseQuarantine(AssetFieldWorkflow):
    name, title, risk_tier = "release-quarantine", "Release recovered endpoint from quarantine", "medium"
    fields = ["quarantined", "network_isolated", "mgmt_path_open"]
    verify_controls = ["END-10", "END-02", "END-04"]

    def prerequisites(self, ctx, target, params):
        from ..jobs.context import build_ctx
        from ..policies.engine import evaluate
        a = ctx.env.asset(target)
        if not a["quarantined"]:
            raise PrereqError("asset is not quarantined")
        res = evaluate(ctx.env.state, build_ctx(ctx.db, ctx.env, ctx.lab), ["END-02", "END-04"])
        bad = [r["control_id"] for r in res if r["subject"] == a["name"] and r["status"] != "pass"]
        if bad:
            raise PrereqError(f"recovery not validated: {bad}")

    def desired(self, ctx, a, params):
        return {"quarantined": False, "network_isolated": False, "mgmt_path_open": True}


# 9
class RestoreMonitoringAgent(AssetFieldWorkflow):
    name, title, risk_tier, pre_approved = "restore-monitoring-agent", "Restart stopped monitoring agent", "low", True
    fields = ["_agent_stopped", "agent"]
    verify_controls = ["END-02"]

    def desired(self, ctx, a, params):
        return {"_agent_stopped": False, "agent": {**a["agent"], "installed": True, "heartbeat_age_s": 30}}


# 10
class RemediateOutdatedPackage(AssetFieldWorkflow):
    name, title, risk_tier = "remediate-outdated-package", "Upgrade package to approved version", "medium"
    fields = ["packages"]
    verify_controls = ["END-09"]
    APPROVED = {"openssl": "3.0.15"}

    def desired(self, ctx, a, params):
        pkg = params.get("package", "openssl")
        if pkg not in self.APPROVED:
            raise PrereqError(f"no approved version for {pkg}")
        return {"packages": {**a["packages"], pkg: self.APPROVED[pkg]}}


# 11
class CloseUnapprovedListener(AssetFieldWorkflow):
    name, title, risk_tier = "close-unapproved-listener", "Close unapproved network listener", "medium"
    fields = ["listeners"]
    verify_controls = ["END-04"]

    def desired(self, ctx, a, params):
        return {"listeners": [p for p in a["listeners"] if p in a["approved_listeners"]]}


# 12
class RestoreFilePermissions(AssetFieldWorkflow):
    name, title, risk_tier, pre_approved = "restore-file-permissions", "Restore approved file permissions", "low", True
    fields = ["file_perms"]
    verify_controls = ["END-08"]

    def desired(self, ctx, a, params):
        return {"file_perms": {**a["file_perms"], **a["approved_file_perms"]}}


# 13
class RotateServiceSecret(Workflow):
    name, title, risk_tier = "rotate-service-secret", "Rotate lab service secret with consumer verification", "medium"
    target_kind = "secret"
    verify_controls = ["SEC-03"]
    rollback_strategy = "repoint consumers to previous secret version (retained during grace period)"
    safety_scope = "local encrypted lab secret store (OpenBao stand-in); values never written to evidence"

    def department(self, ctx, target):
        return ctx.env.identity(ctx.env.find("secrets", target, "ref")["owner"] or "u.sam")["department"]

    def verify_subject(self, ctx, target, params):
        return target

    def snapshot(self, ctx, target, params):
        s = ctx.env.find("secrets", target, "ref")
        return {"secret": copy.deepcopy(s), "consumers": {c: ctx.env.asset(c).get("secret_versions", {}).get(target)
                                                         for c in s["consumers"]}}

    def changes(self, ctx, target, params):
        s = ctx.env.find("secrets", target, "ref")
        return [{"field": "version", "from": s["version"], "to": s["version"] + 1}, {"field": "consumers", "to": s["consumers"]}]

    def apply(self, ctx, target, params):
        s = ctx.env.find("secrets", target, "ref")
        ctx.lab.secrets.ensure(target, s["version"])
        v = ctx.lab.secrets.new_version(target)
        for c in s["consumers"]:
            ctx.env.asset(c).setdefault("secret_versions", {})[target] = v
        s.update(version=v, rotation_due_days=90)
        return {"new_version": v, "fingerprint": ctx.lab.secrets.fingerprint(target, v)}

    def postcondition(self, ctx, target, params):
        s = ctx.env.find("secrets", target, "ref")
        stale = [c for c in s["consumers"] if ctx.env.asset(c).get("secret_versions", {}).get(target) != s["version"]]
        present = ctx.lab.secrets.fingerprint(target, s["version"]) is not None
        ok, msg = super().postcondition(ctx, target, params)
        return ok and present and not stale, f"{msg}; stale consumers={stale}; version present={present}"

    def rollback(self, ctx, target, params, before):
        s = ctx.env.find("secrets", target, "ref")
        s.clear()
        s.update(before["secret"])
        for c, v in before["consumers"].items():
            sv = ctx.env.asset(c).setdefault("secret_versions", {})
            if v is None:
                sv.pop(target, None)
            else:
                sv[target] = v
        return {"consumers_repointed_to": before["secret"]["version"]}


# 14
class RenewCertificate(Workflow):
    name, title, risk_tier, pre_approved = "renew-certificate", "Renew lab server certificate and verify trust", "low", True
    target_kind = "certificate"
    verify_controls = ["SEC-05", "SEC-06"]
    safety_scope = "local lab CA (step-ca stand-in); synthetic *.lab.internal names only"

    def department(self, ctx, target):
        return ctx.env.asset(ctx.env.find("certs", target, "name")["asset"])["department"]

    def verify_subject(self, ctx, target, params):
        return target

    def prerequisites(self, ctx, target, params):
        if not target.endswith(".lab.internal"):
            raise PrereqError("only lab names may be issued")
        if ctx.env.find("certs", target, "name")["revoked"]:
            raise PrereqError("revoked certificate cannot be renewed; issue a new identity")

    def snapshot(self, ctx, target, params):
        return {"cert": copy.deepcopy(ctx.env.find("certs", target, "name")), "pem": ctx.lab.pki.read(target)}

    def changes(self, ctx, target, params):
        c = ctx.env.find("certs", target, "name")
        return [{"field": "days_remaining", "from": c["days_remaining"], "to": 90}]

    def apply(self, ctx, target, params):
        info = ctx.lab.pki.issue(target, ctx.now, days=90)
        v = ctx.lab.pki.verify(target, ctx.now)
        ctx.env.find("certs", target, "name").update(days_remaining=v["days_remaining"], chain_valid=v["chain_valid"])
        return {"serial": info["serial"], "not_after": info["not_after"], "source_class": "LIVE_LOCAL"}

    def postcondition(self, ctx, target, params):
        v = ctx.lab.pki.verify(target, ctx.now)  # independent: re-read file and verify signature/validity
        ok, msg = super().postcondition(ctx, target, params)
        good = v["chain_valid"] and v["days_remaining"] >= 30
        return ok and good, f"{msg}; file verify chain={v['chain_valid']} days={v['days_remaining']}"

    def rollback(self, ctx, target, params, before):
        ctx.lab.pki.restore(target, before["pem"])
        c = ctx.env.find("certs", target, "name")
        c.clear()
        c.update(before["cert"])
        return {"restored": "previous certificate file and registry entry"}


# 15
class RestoreAppConfig(AssetFieldWorkflow):
    name, title, risk_tier = "restore-app-config", "Restore versioned application configuration", "medium"
    fields = ["config_version"]
    verify_controls = ["OPS-05"]

    def desired(self, ctx, a, params):
        return {"config_version": a["approved_config_version"]}


# 16
class OpenVulnTicket(Workflow):
    name, title, risk_tier, pre_approved = "open-vuln-ticket", "Open remediation ticket for high-risk finding", "low", True
    target_kind = "finding"
    verify_controls = ["VUL-02", "VUL-04"]
    rollback_strategy = "revert finding status/owner/ticket fields"
    safety_scope = "finding records in control-plane DB"

    def _f(self, ctx, target) -> Finding:
        f = ctx.db.get(Finding, target)
        if f is None:
            raise PrereqError("finding not found")
        return f

    def department(self, ctx, target):
        return ctx.env.asset(self._f(ctx, target).asset_id)["department"]

    def verify_subject(self, ctx, target, params):
        return target

    def prerequisites(self, ctx, target, params):
        f = self._f(ctx, target)
        if f.status not in ("open", "reopened"):
            raise PrereqError(f"finding status {f.status} not ticketable")
        if not params.get("owner"):
            raise PrereqError("owner required")

    def snapshot(self, ctx, target, params):
        f = self._f(ctx, target)
        return {"status": f.status, "owner": f.owner, "history": list(f.history)}

    def changes(self, ctx, target, params):
        f = self._f(ctx, target)
        return [{"field": "status", "from": f.status, "to": "in_remediation"}, {"field": "owner", "from": f.owner, "to": params["owner"]}]

    def apply(self, ctx, target, params):
        f = self._f(ctx, target)
        ticket = f"TKT-{target[-8:]}"
        f.owner, f.status = params["owner"], "in_remediation"
        f.history = f.history + [{"at": ctx.now.isoformat(), "status": "in_remediation", "ticket": ticket}]
        ctx.db.flush()
        return {"ticket": ticket}

    def postcondition(self, ctx, target, params):
        f = self._f(ctx, target)
        ok = f.status == "in_remediation" and f.owner == params["owner"] and (f.severity != "critical" or f.sla_due is not None)
        return ok, "ticket open with owner and SLA" if ok else "ticket state invalid"

    def rollback(self, ctx, target, params, before):
        f = self._f(ctx, target)
        f.status, f.owner, f.history = before["status"], before["owner"], before["history"]
        ctx.db.flush()
        return {"reverted": target}


# 17
class RestoreDatasetFromBackup(Workflow):
    name, title, risk_tier = "restore-dataset-from-backup", "Restore dataset from verified backup", "medium"
    target_kind = "dataset"
    rollback_strategy = "restore is staged in isolated dir; promotion only after checksum match, else discard"
    safety_scope = "lab runtime data directory only (Restic stand-in)"

    def department(self, ctx, target):
        return "IT-Security"

    def prerequisites(self, ctx, target, params):
        if ctx.lab.backup.latest(target) is None:
            raise PrereqError("no backup available")

    def snapshot(self, ctx, target, params):
        return copy.deepcopy(ctx.env.state["datasets"][target])

    def changes(self, ctx, target, params):
        b = ctx.lab.backup.latest(target)
        return [{"field": "dataset", "from": "missing/corrupt", "to": f"backup {b['id']} ({b['records']} records)"}]

    def apply(self, ctx, target, params):
        import shutil
        b = ctx.lab.backup.latest(target)
        stage = ctx.lab.root / "restore" / f"{target}-{int(ctx.now.timestamp())}"
        res = ctx.lab.backup.restore(b["id"], stage)
        if not res["verified"]:
            shutil.rmtree(stage, ignore_errors=True)
            raise RuntimeError("restored content failed checksum verification")
        shutil.copy2(stage / f"{target}.csv", ctx.lab.backup.data / f"{target}.csv")
        ctx.env.state["datasets"][target].update(present=True, records=res["restored"]["records"], sha256=res["restored"]["sha256"])
        ctx.notes["restore"] = res
        return {"backup": b["id"], "restore_seconds": res["seconds"], "records": res["restored"]["records"], "source_class": "LIVE_LOCAL"}

    def postcondition(self, ctx, target, params):
        b = ctx.lab.backup.latest(target)
        got = ctx.lab.backup.describe(ctx.lab.backup.data / f"{target}.csv")
        ok = got["sha256"] == b["sha256"] and got["records"] == b["records"]
        return ok, f"records={got['records']}/{b['records']} sha_match={got['sha256'] == b['sha256']}"

    def rollback(self, ctx, target, params, before):
        ctx.env.state["datasets"][target] = before
        return {"note": "promotion reverted in state; staged copy retained for forensics"}


# 18
class ReevaluateExceptions(Workflow):
    name, title, risk_tier, pre_approved = "reevaluate-exceptions", "Expire lapsed exceptions and escalate overdue findings", "low", True
    target_kind = "environment"
    verify_controls = ["VUL-05", "VUL-07"]
    rollback_strategy = "restore exception statuses and escalation flags"
    safety_scope = "exception and finding records"

    def department(self, ctx, target):
        return "IT-Security"

    def verify_subject(self, ctx, target, params):
        return None

    def snapshot(self, ctx, target, params):
        ex = {e.id: e.status for e in ctx.db.execute(select(PolicyException)).scalars()}
        fs = {f.id: list(f.history) for f in ctx.db.execute(select(Finding)).scalars()}
        return {"exceptions": ex, "findings": fs}

    def _now(self, ctx):
        return ctx.now.replace(tzinfo=None)

    def changes(self, ctx, target, params):
        now = self._now(ctx)
        exp = [e.id for e in ctx.db.execute(select(PolicyException)).scalars() if e.status == "active" and e.expires_at <= now]
        od = [f.id for f in ctx.db.execute(select(Finding)).scalars()
              if f.status in ("open", "in_remediation", "reopened") and f.sla_due and f.sla_due < now
              and not any(h.get("escalated") for h in f.history)]
        return [{"field": "exceptions.expire", "items": exp}, {"field": "findings.escalate", "items": od}]

    def apply(self, ctx, target, params):
        ch = self.changes(ctx, target, params)
        for e in ctx.db.execute(select(PolicyException)).scalars():
            if e.id in ch[0]["items"]:
                e.status = "expired"
        for f in ctx.db.execute(select(Finding)).scalars():
            if f.id in ch[1]["items"]:
                f.history = f.history + [{"at": ctx.now.isoformat(), "escalated": True, "to": "security-lead"}]
                if f.status == "excepted":
                    f.status = "open"
        ctx.db.flush()
        return {"expired": ch[0]["items"], "escalated": ch[1]["items"]}

    def rollback(self, ctx, target, params, before):
        for e in ctx.db.execute(select(PolicyException)).scalars():
            if e.id in before["exceptions"]:
                e.status = before["exceptions"][e.id]
        for f in ctx.db.execute(select(Finding)).scalars():
            if f.id in before["findings"]:
                f.history = before["findings"][f.id]
        ctx.db.flush()
        return {"restored": True}


WORKFLOWS: dict[str, Workflow] = {w.name: w for w in (
    ReconcileAssetOwner(), DisableIdentity(), RemovePrivilegedMembership(), RevokeIdentitySessions(), RemoveExpiredVpnPeer(),
    RestoreFirewallPolicy(), QuarantineEndpoint(), ReleaseQuarantine(), RestoreMonitoringAgent(), RemediateOutdatedPackage(),
    CloseUnapprovedListener(), RestoreFilePermissions(), RotateServiceSecret(), RenewCertificate(), RestoreAppConfig(),
    OpenVulnTicket(), RestoreDatasetFromBackup(), ReevaluateExceptions())}
if len(WORKFLOWS) != 18:
    raise RuntimeError("workflow registry incomplete")
