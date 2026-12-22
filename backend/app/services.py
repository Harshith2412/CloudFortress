"""Platform service layer used by the API, CLI and scenario runner."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import uuid
from datetime import datetime, timedelta

from sqlalchemy import func, select

from .evidence import audit
from .evidence.store import EvidenceStore, redact
from .findings.normalize import ReportError, fingerprint, parse
from .integrations.scope import OutOfScope, guard_from_state
from .jobs.context import LabBackends, build_ctx
from .jobs.service import Orchestrator
from .models import AccessGrant, Asset, ControlEvaluation, Event, Finding, Identity, Incident, PolicyException, RiskAssessment, SecurityControl
from .policies.engine import coverage, evaluate, load_catalog
from .risk.model import score, sla_due
from .simulator.environment import SimEnvironment


class ServiceError(Exception):
    def __init__(self, code: int, msg: str):
        super().__init__(msg)
        self.code, self.msg = code, msg


ASSET_FIELDS = ("name", "asset_type", "department", "owner", "criticality", "zone", "os", "environment", "lifecycle")
RUNBOOK_FOR = {"agent_heartbeat_missing": "RB-05-endpoint-visibility-loss", "ids_alert": "RB-04-suspicious-network-event",
               "privilege_change": "RB-02-excessive-privilege", "vpn_peer_unauthorized": "RB-03-unauthorized-vpn-peer",
               "login_anomaly": "RB-01-compromised-user", "secret_exposure": "RB-09-secret-exposure",
               "backup_failed": "RB-10-backup-restore-failure", "cert_expiry": "RB-08-certificate-expiry",
               "config_drift": "RB-07-misconfiguration-drift", "high_risk_vuln": "RB-06-high-risk-vulnerability"}


class Platform:
    def __init__(self, db, settings, lab: LabBackends, correlation_id: str | None = None):
        self.db, self.settings, self.lab = db, settings, lab
        self.cid = correlation_id or uuid.uuid4().hex[:16]
        self.evidence = EvidenceStore(lab.evidence_root)
        self._env = None
        self.jobs = Orchestrator(self)

    @property
    def env(self) -> SimEnvironment:
        if self._env is None:
            self._env = SimEnvironment(self.db)
        return self._env

    def now_naive(self) -> datetime:
        return self.env.now.replace(tzinfo=None)

    # ------------------------------------------------------------ bootstrap
    def ensure_catalog(self):
        cat = load_catalog()
        for c in cat["controls"]:
            row = self.db.get(SecurityControl, c["id"])
            if row is None:
                self.db.add(SecurityControl(id=c["id"], version=c["version"], title=c["title"], family=c["id"][:3],
                                            target=c["target"], severity=c["severity"], definition=c))
            elif row.version != c["version"]:
                row.version, row.definition, row.title, row.severity = c["version"], c, c["title"], c["severity"]
        self.db.commit()

    def seed(self, actor: str, reset: bool = False) -> dict:
        if reset:
            self.env.reset()
        self.ensure_catalog()
        inv = self.sync_inventory(actor)
        st = self.env.state
        for s in st["secrets"]:
            self.lab.secrets.ensure(s["ref"], s["version"])
        for c in st["certs"]:
            if not c["revoked"] and self.lab.pki.read(c["name"]) is None:
                self.lab.pki.issue(c["name"], self.env.now, days=c["days_remaining"])
        ds = st["datasets"]["fin-ledger-sample"]
        d = self.lab.backup.seed_dataset("fin-ledger-sample", ds["records"])
        ds["sha256"] = d["sha256"]
        self.lab.backup.backup("fin-ledger-sample")
        self.env.save()
        audit.append(self.db, actor, "lab.seed", "environment", self.cid, {"reset": reset, "seed": st["seed_version"]})
        self.db.commit()
        return {"inventory": inv, "seed_version": st["seed_version"], "clock": st["clock"]}

    # ------------------------------------------------------------ inventory
    def sync_inventory(self, actor: str) -> dict:
        now = self.now_naive()
        created = updated = 0
        drift = []
        for a in self.env.state["assets"]:
            row = self.db.execute(select(Asset).where(Asset.external_id == a["external_id"])).scalar_one_or_none()
            attrs = {k: a[k] for k in ("ip", "hostname", "listeners", "quarantined", "config_version")}
            if row is None:
                self.db.add(Asset(id=a["id"], external_id=a["external_id"], runtime_class=a["runtime_class"],
                                  first_seen=now, last_seen=now, attributes=attrs, **{k: a[k] for k in ASSET_FIELDS}))
                created += 1
            else:
                changed = [k for k in ASSET_FIELDS if getattr(row, k) != a[k]] + [k for k in attrs if row.attributes.get(k) != attrs[k]]
                if changed:
                    drift.append({"asset": a["id"], "fields": changed})
                    for k in ASSET_FIELDS:
                        setattr(row, k, a[k])
                    row.attributes = attrs
                    updated += 1
                row.last_seen = now
        for i in self.env.state["identities"]:
            row = self.db.get(Identity, i["id"])
            vals = dict(username=i["username"], kind=i["kind"], department=i["department"], owner=i.get("owner"),
                        status=i["status"], groups=i["groups"], attributes={"mfa": i.get("mfa"), "last_login_days": i.get("last_login_days")})
            if row is None:
                self.db.add(Identity(id=i["id"], **vals))
            else:
                for k, v in vals.items():
                    setattr(row, k, v)
        self.db.flush()
        existing = {g.id for g in self.db.execute(select(AccessGrant)).scalars()}
        live = set()
        for g in self.env.state["grants"]:
            idn = self.db.execute(select(Identity).where(Identity.username == g["identity"])).scalar_one()
            live.add(g["id"])
            exp = now + timedelta(days=g["expires_in_days"])
            if g["id"] in existing:
                row = self.db.get(AccessGrant, g["id"])
                row.expires_at, row.approval_ref = exp, g.get("approval_ref")
            else:
                self.db.add(AccessGrant(id=g["id"], identity_id=idn.id, resource=g["resource"], privileged=g["privileged"],
                                        approval_ref=g.get("approval_ref"), expires_at=exp))
        for gid in existing - live:
            self.db.delete(self.db.get(AccessGrant, gid))
        audit.append(self.db, actor, "inventory.sync", "inventory", self.cid, {"created": created, "updated": updated})
        self.db.commit()
        return {"created": created, "updated": updated, "drift": drift, "assets": self.db.scalar(select(func.count(Asset.id)))}

    def import_inventory(self, actor: str, fmt: str, text: str) -> dict:
        """NetBox device export (authoritative) or GLPI CSV (reconciled to NetBox external IDs)."""
        if len(text) > 2_000_000:
            raise ServiceError(413, "import too large")
        try:
            if fmt == "netbox-json":
                rows = [{"external_id": f"netbox:{d['id']}", "name": d["name"], "asset_type": d["role"]["slug"],
                         "department": d["tenant"]["name"], "owner": (d.get("custom_fields") or {}).get("owner"),
                         "criticality": int((d.get("custom_fields") or {}).get("criticality") or 3),
                         "zone": (d.get("site") or {}).get("slug", "app"), "os": (d.get("platform") or {}).get("name"),
                         "environment": "prod", "lifecycle": d["status"]["value"]} for d in json.loads(text)["results"]]
            elif fmt == "glpi-csv":
                rows = [{"external_id": r["netbox_ref"] or f"glpi:{r['id']}", "name": r["name"], "asset_type": r["type"],
                         "department": r["entity"], "owner": r["user"] or None, "criticality": int(r["criticality"]),
                         "zone": r["zone"], "os": r["os"] or None, "environment": "prod", "lifecycle": r["state"]}
                        for r in csv.DictReader(io.StringIO(text))]
            else:
                raise ServiceError(422, "format must be netbox-json or glpi-csv")
        except (KeyError, ValueError, TypeError, json.JSONDecodeError) as e:
            raise ServiceError(422, f"malformed import: {e}") from e
        now, created, merged, rejected = self.now_naive(), 0, 0, []
        seen = set()
        for r in rows:
            if r["external_id"] in seen:
                rejected.append({"external_id": r["external_id"], "reason": "duplicate in import"})
                continue
            seen.add(r["external_id"])
            if not 1 <= r["criticality"] <= 5 or r["department"] not in self.env.state["departments"]:
                rejected.append({"external_id": r["external_id"], "reason": "invalid criticality/department"})
                continue
            row = self.db.execute(select(Asset).where(Asset.external_id == r["external_id"])).scalar_one_or_none()
            by_name = self.db.execute(select(Asset).where(Asset.name == r["name"])).scalar_one_or_none()
            if row is None and by_name is not None:
                row = by_name  # same asset known under another source ID: merge, keep authoritative ID
                row.attributes = {**row.attributes, "aliases": sorted(set(row.attributes.get("aliases", []) + [r["external_id"]]))}
                merged += 1
                row.last_seen = now
                continue
            if row is None:
                self.db.add(Asset(id=f"AST-I{hashlib.sha256(r['external_id'].encode()).hexdigest()[:8]}", runtime_class="SIMULATED",
                                  first_seen=now, last_seen=now, attributes={"imported_from": fmt}, **r))
                created += 1
            else:
                row.last_seen = now
                merged += 1
        audit.append(self.db, actor, "inventory.import", fmt, self.cid, {"created": created, "merged": merged, "rejected": len(rejected)})
        self.db.commit()
        return {"created": created, "merged": merged, "rejected": rejected}

    def inventory_issues(self, stale_days: int = 14) -> dict:
        now = self.now_naive()
        assets = list(self.db.execute(select(Asset)).scalars())
        ips = {}
        dups = []
        for a in assets:
            ip = a.attributes.get("ip")
            if ip:
                if ip in ips:
                    dups.append([ips[ip], a.id])
                ips[ip] = a.id
        return {"unowned": [a.id for a in assets if not a.owner],
                "stale": [a.id for a in assets if (now - a.last_seen).days > stale_days],
                "duplicates": dups}

    # ------------------------------------------------------------ assessment
    def assess(self, actor: str, control_ids: list[str] | None = None) -> dict:
        self.ensure_catalog()
        self.sync_inventory(actor)
        run_id = f"RUN-{uuid.uuid4().hex[:10]}"
        all_ids = [c["id"] for c in load_catalog()["controls"] if not control_ids or c["id"] in control_ids]
        # Phase 1: environment controls; update the finding store from their results.
        phase1 = [c for c in all_ids if not c.startswith("VUL-")]
        results = evaluate(self.env.state, build_ctx(self.db, self.env, self.lab), phase1) if phase1 else []
        changes = self._policy_findings(results, run_id)
        # Phase 2: finding-store controls evaluated against the updated store (no stale states).
        phase2 = [c for c in all_ids if c.startswith("VUL-")]
        if phase2:
            r2 = evaluate(self.env.state, build_ctx(self.db, self.env, self.lab), phase2)
            c2 = self._policy_findings(r2, run_id)
            changes = {k: changes[k] + c2[k] for k in changes}
            results += r2
        now = self.now_naive()
        ev = self.evidence.put(self.db, "control_assessment", {"run_id": run_id, "results": results}, "SIMULATED", now,
                               known_secrets=self.lab.secrets.all_values())
        for r in results:
            self.db.add(ControlEvaluation(run_id=run_id, control_id=r["control_id"], control_version=r["control_version"],
                                          subject=r["subject"], status=r["status"], reason=r["reason"],
                                          source_class="SIMULATED", evidence_id=ev.id, evaluated_at=now))
        audit.append(self.db, actor, "assessment.run", run_id, self.cid, {"evaluations": len(results)})
        self.db.commit()
        return {"run_id": run_id, "coverage": coverage(results), "evidence": ev.id, "findings": changes,
                "source_class": "SIMULATED", "catalog_sha256": load_catalog()["catalog_sha256"]}

    def _subject_meta(self, subject: str) -> tuple[str | None, str, int, str]:
        try:
            a = self.env.asset(subject)
            return a["id"], a["department"], a["criticality"], a["zone"]
        except KeyError:
            pass
        try:
            i = self.env.identity(subject)
            return None, i["department"], 4 if i["kind"] != "human" else 3, "mgmt"
        except KeyError:
            return None, "IT-Security", 4, "mgmt"

    def _policy_findings(self, results, run_id) -> dict:
        now = self.now_naive()
        opened = reopened = closed = 0
        for r in results:
            rule = f"control:{r['control_id']}"
            asset_id, dept, crit, zone = self._subject_meta(r["subject"])
            fp = fingerprint(asset_id or r["subject"], rule)
            f = self.db.execute(select(Finding).where(Finding.fingerprint == fp)).scalar_one_or_none()
            if r["status"] == "fail":
                if f is None:
                    f = Finding(id=f"F-{fp[:12]}", fingerprint=fp, schema_version="FND-1", asset_id=asset_id, subject=r["subject"],
                                department=dept, source="policy", source_class="SIMULATED", rule_id=rule,
                                title=f"{r['control_id']} failed: {r['reason']}"[:256], severity=r["severity"], status="open",
                                first_seen=now, last_seen=now, history=[{"at": now.isoformat(), "status": "open", "run": run_id}],
                                raw_evidence=[{"run": run_id, "reason": r["reason"]}])
                    self.db.add(f)
                    opened += 1
                else:
                    f.last_seen, f.occurrences = now, f.occurrences + 1
                    if f.status == "closed":
                        f.status = "reopened"
                        f.history = f.history + [{"at": now.isoformat(), "status": "reopened", "run": run_id}]
                        reopened += 1
                self._score(f, crit, zone)
            elif r["status"] == "pass" and f is not None and f.status not in ("closed", "excepted"):
                f.status = "closed"
                f.history = f.history + [{"at": now.isoformat(), "status": "closed", "run": run_id, "verified_by_reassessment": True}]
                closed += 1
        # Subjects no longer evaluated (or not applicable) by a control that ran: close as no longer applicable.
        # Subjects whose result is "unknown" stay open — missing data never closes a finding.
        ran = {r["control_id"] for r in results}
        live = {(r["control_id"], r["subject"]) for r in results if r["status"] not in ("not_applicable",)}
        for f in self.db.execute(select(Finding).where(Finding.source == "policy",
                                                       Finding.status.in_(("open", "reopened", "in_remediation")))).scalars():
            cid = f.rule_id.split(":", 1)[1]
            if cid in ran and (cid, f.subject) not in live:
                f.status = "closed"
                f.history = f.history + [{"at": now.isoformat(), "status": "closed", "run": run_id, "reason": "no longer applicable",
                                          "verified_by_reassessment": True}]
                closed += 1
        self.db.flush()
        return {"opened": opened, "reopened": reopened, "closed": closed}

    def _score(self, f: Finding, crit: int, zone: str) -> dict:
        s = score(f.severity, crit, zone, f.cvss, f.epss, f.kev)
        self.db.add(RiskAssessment(finding_id=f.id, score=s["score"], priority=s["priority"], components=s["components"],
                                   policy_version=s["policy_version"], computed_at=self.now_naive()))
        if f.sla_due is None or f.status == "reopened":
            f.sla_due = sla_due(s["priority"], f.first_seen)
        return s

    # ------------------------------------------------------------ scanners
    def simulated_scan(self, asset_name: str) -> str:
        """Generates a Greenbone-format XML report from simulator state for an in-scope asset."""
        guard = guard_from_state(self.env.state)
        a = self.env.asset(asset_name)
        guard.validate(a["hostname"])
        res = []
        from .policies.evaluators import MIN_VERSIONS, _v
        for p, ver in a["packages"].items():
            if p in MIN_VERSIONS and _v(ver) < MIN_VERSIONS[p]:
                res.append(("1.3.6.1.4.1.25623.1.0.900001", f"{p} {ver} below minimum supported version", "High", "7.5", "general/tcp"))
        for port in sorted(set(a["listeners"]) - set(a["approved_listeners"])):
            res.append(("1.3.6.1.4.1.25623.1.0.900002", f"Unexpected service on port {port}", "Medium", "5.3", f"{port}/tcp"))
        body = "".join(f"<result><host>{a['ip']}</host><port>{port}</port><nvt oid=\"{oid}\"><name>{n}</name></nvt>"
                       f"<threat>{t}</threat><severity>{sv}</severity></result>" for oid, n, t, sv, port in res)
        a["last_assessed_days"] = 0
        self.env.save()
        return f"<report><results>{body}</results></report>"

    def ingest_report(self, actor: str, fmt: str, text: str, source_class: str = "CONTRACT_TESTED") -> dict:
        try:
            items = parse(fmt, text)
        except ReportError as e:
            raise ServiceError(422, f"report rejected: {e}") from e
        guard = guard_from_state(self.env.state, rate_per_min=10_000)
        now = self.now_naive()
        created, deduped, rejected = 0, 0, []
        by_ip = {a["ip"]: a for a in self.env.state["assets"]}
        for it in items:
            try:
                guard.validate(it["host"])
            except OutOfScope as e:
                rejected.append({"host": it["host"], "reason": str(e)})
                continue
            a = by_ip.get(it["host"]) or self.env.asset(it["host"])
            fp = fingerprint(a["id"], it["rule_id"], it["location"])
            f = self.db.execute(select(Finding).where(Finding.fingerprint == fp)).scalar_one_or_none()
            raw = redact({"source": it["source"], "raw": it["raw"]})
            if f is None:
                f = Finding(id=f"F-{fp[:12]}", fingerprint=fp, schema_version="FND-1", asset_id=a["id"], subject=a["name"],
                            department=a["department"], source=it["source"], source_class=source_class, rule_id=it["rule_id"],
                            title=it["title"][:256], severity=it["severity"], cvss=it["cvss"], epss=it.get("epss"), kev=it.get("kev"),
                            enrichment_source=it.get("enrichment_source"), status="open", first_seen=now, last_seen=now,
                            history=[{"at": now.isoformat(), "status": "open", "source": it["source"]}], raw_evidence=[raw])
                self.db.add(f)
                created += 1
            else:
                f.last_seen, f.occurrences = now, f.occurrences + 1
                f.raw_evidence = (f.raw_evidence + [raw])[-10:]
                if f.status == "closed":
                    f.status = "reopened"
                    f.history = f.history + [{"at": now.isoformat(), "status": "reopened", "source": it["source"]}]
                deduped += 1
            self._score(f, a["criticality"], a["zone"])
        audit.append(self.db, actor, "findings.ingest", fmt, self.cid, {"created": created, "deduped": deduped, "rejected": len(rejected)})
        self.db.commit()
        return {"parsed": len(items), "created": created, "deduplicated": deduped, "rejected": rejected}

    def triage_finding(self, principal, finding_id: str, owner: str, note: str = "") -> Finding:
        f = self.db.get(Finding, finding_id)
        if f is None or not principal.in_scope(f.department):
            raise ServiceError(404, "finding not found")
        try:
            i = self.env.identity(owner)
        except KeyError as e:
            raise ServiceError(422, "owner must be a known identity") from e
        if i["status"] != "active" or i["kind"] == "service":
            raise ServiceError(422, "owner must be an active human identity")
        f.owner = owner
        f.history = f.history + [{"at": self.env.now.isoformat(), "triaged_by": principal.sub, "owner": owner, "note": note[:500]}]
        audit.append(self.db, principal.sub, "finding.triage", f.id, self.cid, {"owner": owner})
        self.db.commit()
        return f

    def verify_finding(self, actor: str, finding_id: str) -> dict:
        f = self.db.get(Finding, finding_id)
        if f is None:
            raise ServiceError(404, "finding not found")
        now = self.now_naive()
        if f.source == "policy":
            res = [r for r in evaluate(self.env.state, build_ctx(self.db, self.env, self.lab), [f.rule_id.split(":", 1)[1]])
                   if r["subject"] == f.subject]
            fixed = bool(res) and all(r["status"] == "pass" for r in res)
            how = f"policy re-evaluation: {[r['status'] for r in res]}"
        else:
            if not f.asset_id:
                raise ServiceError(409, "cannot reassess finding without asset")
            a = self.db.get(Asset, f.asset_id)
            report = self.simulated_scan(a.name)
            items = parse("greenbone-xml", report)
            fixed = not any(fingerprint(f.asset_id, i["rule_id"], i["location"]) == f.fingerprint for i in items)
            how = f"independent rescan of {a.name}: {len(items)} result(s)"
        if fixed:
            f.status = "closed"
            f.history = f.history + [{"at": now.isoformat(), "status": "closed", "verified_by_reassessment": True, "method": how, "by": actor}]
        else:
            f.status = "reopened" if f.status in ("closed", "in_remediation", "pending_verification") else f.status
            f.history = f.history + [{"at": now.isoformat(), "status": f.status, "verification_failed": True, "method": how}]
        audit.append(self.db, actor, "finding.verify", f.id, self.cid, {"fixed": fixed})
        self.db.commit()
        return {"finding": f.id, "fixed": fixed, "status": f.status, "method": how}

    # ------------------------------------------------------------ events & detections
    def ingest_events(self, actor: str, events: list[dict]) -> dict:
        now = self.now_naive()
        accepted, duplicates, invalid, alerts = 0, 0, [], []
        for raw in events[:1000]:
            try:
                ts = datetime.fromisoformat(raw["source_ts"]).replace(tzinfo=None)
                cat = raw["category"]
                if cat not in ("identity", "endpoint", "network", "configuration", "application"):
                    raise ValueError("bad category")
                if ts > now + timedelta(minutes=5) or ts < now - timedelta(days=30):
                    raise ValueError("timestamp outside accepted window")
                sev = raw.get("severity", "info")
                if sev not in ("info", "low", "medium", "high", "critical"):
                    raise ValueError("bad severity")
                payload = redact(raw.get("data", {}))
                etype = str(raw["type"])[:64]
            except (KeyError, ValueError, TypeError) as e:
                invalid.append({"error": str(e)[:100]})
                continue
            eid = raw.get("id") or hashlib.sha256(json.dumps(raw, sort_keys=True, default=str).encode()).hexdigest()[:32]
            if self.db.get(Event, eid):
                duplicates += 1
                continue
            dkey = hashlib.sha256(f"{cat}|{etype}|{raw.get('asset')}".encode()).hexdigest()[:32]
            prior = self.db.execute(select(Event).where(Event.dedup_key == dkey,
                                                        Event.source_ts.between(ts - timedelta(minutes=15), ts + timedelta(minutes=15)))
                                    ).scalars().first()
            ev = Event(id=eid, category=cat, source=str(raw.get("source", "unknown"))[:32], source_ts=ts, ingest_ts=now,
                       asset_id=raw.get("asset"), correlation_id=raw.get("correlation_id"), dedup_key=dkey, severity=sev,
                       payload={"type": etype, **payload})
            self.db.add(ev)
            accepted += 1
            if prior is not None:
                prior.alert_count += 1  # alert dedup: same signal within window
            elif sev in ("high", "critical") and etype in RUNBOOK_FOR:
                alerts.append(self._incident_for(etype, raw.get("asset"), sev, eid))
        self.db.commit()
        return {"accepted": accepted, "duplicates": duplicates, "invalid": invalid, "incidents": [a for a in alerts if a]}

    def _incident_for(self, etype, asset, sev, eid) -> str | None:
        rb = RUNBOOK_FOR[etype]
        for inc in self.db.execute(select(Incident).where(Incident.runbook == rb, Incident.status.notin_(("closed",)))).scalars():
            if asset in inc.evidence_refs:
                inc.evidence_refs = inc.evidence_refs + [eid]
                return None
        dept = "IT-Security"
        try:
            dept = self.env.asset(asset)["department"] if asset else dept
        except KeyError:
            pass
        inc = Incident(id=f"INC-{uuid.uuid4().hex[:10]}", title=f"{etype} on {asset}", severity=sev, status="triage", owner=None,
                       runbook=rb, department=dept, timeline=[{"at": self.env.now.isoformat(), "entry": f"opened from event {eid}"}],
                       evidence_refs=[asset, eid], opened_at=self.now_naive())
        self.db.add(inc)
        self.db.flush()
        return inc.id

    def monitor(self, actor: str) -> dict:
        """Derive telemetry events from the simulated environment (agent heartbeats, sensor freshness)."""
        evs = []
        for a in self.env.state["assets"]:
            h = a["agent"].get("heartbeat_age_s")
            if a["agent"]["installed"] and h is not None and h > 300:
                evs.append({"id": f"hb-{a['id']}-{self.env.state['tick']}", "category": "endpoint", "type": "agent_heartbeat_missing",
                            "source": "wazuh-sim", "asset": a["name"], "severity": "high", "source_ts": self.env.now.isoformat(),
                            "data": {"heartbeat_age_s": h}})
        return self.ingest_events(actor, evs)

    # ------------------------------------------------------------ data protection
    def place_canary(self, actor: str, rel_dir: str) -> dict:
        import re as _re
        import secrets as _s
        if not _re.fullmatch(r"/[a-z0-9/_-]{1,64}", rel_dir) or ".." in rel_dir:
            raise ServiceError(422, "invalid lab share path")
        d = (self.lab.root / "shares").resolve() / rel_dir.lstrip("/")
        if (self.lab.root / "shares").resolve() not in d.parents:
            raise ServiceError(422, "path escapes share root")
        d.mkdir(parents=True, exist_ok=True)
        tok = f"CFCANARY-{_s.token_hex(8)}"
        (d / "canary.txt").write_text(f"synthetic employee record (benign canary) {tok}\n")
        audit.append(self.db, actor, "dlp.canary_placed", rel_dir, self.cid, {"token_suffix": tok[-4:]})
        self.db.commit()
        return {"path": rel_dir, "token_suffix": tok[-4:], "source_class": "LIVE_LOCAL"}

    def dlp_scan(self, actor: str) -> dict:
        from .integrations.dlp import scan
        root = self.lab.root / "shares"
        root.mkdir(parents=True, exist_ok=True)
        d = self.env.state["dlp"]
        hits = scan(root, d["authorized_locations"])
        d["canary_locations"] = [{"path": h["path"], "detected": True} for h in hits]
        self.env.save()
        unauth = [h for h in hits if not h["authorized"]]
        ev = self.evidence.put(self.db, "dlp_scan", {"hits": hits}, "LIVE_LOCAL", self.now_naive())
        out = {"hits": len(hits), "unauthorized": unauth, "evidence": ev.id, "source_class": "LIVE_LOCAL"}
        if unauth:
            out["events"] = self.ingest_events(actor, [{"category": "application", "type": "secret_exposure", "source": "cf-dlp",
                                                        "asset": "ops-legacy-nas", "severity": "high", "source_ts": self.env.now.isoformat(),
                                                        "data": {"paths": sorted({h['path'] for h in unauth})}}])
        self.db.commit()
        return out

    # ------------------------------------------------------------ incidents
    def incident_action(self, principal, incident_id: str, action: str, body: dict) -> Incident:
        inc = self.db.get(Incident, incident_id)
        if inc is None or not principal.in_scope(inc.department):
            raise ServiceError(404, "incident not found")
        now = self.env.now.isoformat()
        transitions = {"triage": ("triage", "open"), "contain": ("open", "contained"), "recover": ("contained", "recovered"),
                       "close": ("recovered", "closed")}
        if action == "assign":
            inc.owner = body.get("owner") or principal.sub
            inc.timeline = inc.timeline + [{"at": now, "entry": f"assigned to {inc.owner}", "by": principal.sub}]
        elif action == "note":
            inc.timeline = inc.timeline + [{"at": now, "entry": str(body.get("text", ""))[:1000], "by": principal.sub}]
        elif action in transitions:
            frm, to = transitions[action]
            if inc.status != frm:
                raise ServiceError(409, f"cannot {action} from {inc.status}")
            if action == "close":
                from .models import Job, RemediationPlan
                plans = list(self.db.execute(select(RemediationPlan).where(RemediationPlan.incident_id == inc.id)).scalars())
                if not plans or any(p.status != "executed" for p in plans):
                    raise ServiceError(409, "closure requires all linked remediation plans executed and verified")
                for p in plans:
                    j = self.db.execute(select(Job).where(Job.plan_id == p.id, Job.status == "succeeded")).scalar_one_or_none()
                    if j is None:
                        raise ServiceError(409, f"plan {p.id} has no verified job")
                inc.closed_at = self.now_naive()
            if action == "triage" and body.get("severity"):
                inc.severity = body["severity"]
            inc.status = to
            inc.timeline = inc.timeline + [{"at": now, "entry": f"{action}: {body.get('note', '')}"[:500], "by": principal.sub}]
        else:
            raise ServiceError(422, "unknown action")
        audit.append(self.db, principal.sub, f"incident.{action}", inc.id, self.cid, {"status": inc.status})
        self.db.commit()
        return inc

    # ------------------------------------------------------------ exceptions
    def request_exception(self, principal, control_id: str, subject: str, owner: str, justification: str, days: int) -> PolicyException:
        if control_id not in {c["id"] for c in load_catalog()["controls"]}:
            raise ServiceError(422, "unknown control")
        if subject in ("*", "") or not justification.strip() or not 1 <= days <= 90:
            raise ServiceError(422, "exception requires exact subject, justification and 1-90 day expiry")
        e = PolicyException(id=f"EXC-{uuid.uuid4().hex[:8]}", control_id=control_id, subject=subject, owner=owner,
                            requested_by=principal.sub, justification=justification[:2000],
                            expires_at=self.now_naive() + timedelta(days=days), status="pending")
        self.db.add(e)
        audit.append(self.db, principal.sub, "exception.request", e.id, self.cid, {"control": control_id, "subject": subject})
        self.db.commit()
        return e

    def decide_exception(self, principal, exc_id: str, approve: bool) -> PolicyException:
        e = self.db.get(PolicyException, exc_id)
        if e is None:
            raise ServiceError(404, "exception not found")
        if e.status != "pending":
            raise ServiceError(409, f"exception is {e.status}")
        if e.requested_by == principal.sub:
            raise ServiceError(403, "requester cannot approve own exception")
        e.status, e.approved_by = ("active" if approve else "rejected"), principal.sub
        for f in self.db.execute(select(Finding).where(Finding.rule_id == f"control:{e.control_id}", Finding.subject == e.subject)).scalars():
            if approve and f.status in ("open", "reopened"):
                f.status = "excepted"
        audit.append(self.db, principal.sub, "exception." + ("approve" if approve else "reject"), e.id, self.cid, {})
        self.db.commit()
        return e
