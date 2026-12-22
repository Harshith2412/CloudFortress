"""CloudFortress HTTP API (FastAPI)."""
from __future__ import annotations

import csv
import io
import secrets
import time
import uuid
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

import yaml
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select

from .. import __version__
from ..auth.core import AuthError, OIDCVerifier, Principal, SimAuthority, load_operators
from ..config import Settings, get_settings
from ..db import Database
from ..evidence import audit
from ..jobs.context import LabBackends
from ..jobs.service import WorkflowError
from ..models import (
    AccessGrant,
    Approval,
    Asset,
    AuditEvent,
    ControlEvaluation,
    Event,
    Evidence,
    Finding,
    Identity,
    Incident,
    Job,
    JobStep,
    PolicyException,
    RemediationPlan,
    RiskAssessment,
    RollbackRecord,
    SecurityControl,
)
from ..policies.engine import coverage, load_catalog
from ..risk.model import sort_key
from ..services import Platform, ServiceError
from ..simulator.faults import FAULTS, apply_fault
from ..workflows.catalog import WORKFLOWS

ROOT = Path(__file__).resolve().parents[3]


# ---------------------------------------------------------------- request models
class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_.\-]+$")
    password: str = Field(min_length=1, max_length=256)


class PlanIn(BaseModel):
    workflow: str = Field(max_length=64)
    target: str = Field(max_length=128, pattern=r"^[A-Za-z0-9_.:/\-]+$")
    params: dict[str, Any] = Field(default_factory=dict)
    finding_id: str | None = Field(default=None, max_length=64)
    incident_id: str | None = Field(default=None, max_length=64)

    @field_validator("target")
    @classmethod
    def _no_traversal(cls, v: str) -> str:
        if ".." in v or v.startswith("/"):
            raise ValueError("path traversal sequences are not allowed in targets")
        return v


class PlanRevision(BaseModel):
    params: dict[str, Any]


class ApprovalIn(BaseModel):
    plan_version: int
    plan_hash: str = Field(min_length=64, max_length=64)
    decision: str = Field(default="approve", pattern="^(approve|reject)$")
    comment: str = Field(default="", max_length=500)


class ImportIn(BaseModel):
    format: str = Field(max_length=32)
    content: str = Field(max_length=5_000_000)


class ExceptionIn(BaseModel):
    control_id: str = Field(max_length=16)
    subject: str = Field(max_length=128)
    owner: str = Field(max_length=64)
    justification: str = Field(max_length=2000)
    days: int = Field(ge=1, le=90)


class IncidentIn(BaseModel):
    title: str = Field(max_length=256)
    severity: str = Field(pattern="^(low|medium|high|critical)$")
    runbook: str = Field(max_length=64)
    department: str = Field(max_length=32)


class FaultIn(BaseModel):
    fault: str = Field(max_length=64)


class ClockIn(BaseModel):
    seconds: int = Field(ge=1, le=90 * 86400)


class HooksIn(BaseModel):
    fail_postcondition: list[str] = Field(default_factory=list)
    fail_rollback: list[str] = Field(default_factory=list)
    transient_failures: int = Field(default=0, ge=0, le=10)


# ---------------------------------------------------------------- helpers
def page(items: list, offset: int, limit: int) -> dict:
    return {"total": len(items), "offset": offset, "limit": limit, "items": items[offset:offset + limit]}


def row(o, *fields) -> dict:
    d = {}
    for f in fields:
        v = getattr(o, f)
        d[f] = v.isoformat() if hasattr(v, "isoformat") else v
    return d


ASSET_F = ("id", "external_id", "name", "asset_type", "department", "owner", "criticality", "zone", "os", "environment",
           "lifecycle", "runtime_class", "attributes", "first_seen", "last_seen")
FINDING_F = ("id", "fingerprint", "schema_version", "asset_id", "subject", "department", "source", "source_class", "rule_id",
             "title", "severity", "cvss", "epss", "kev", "enrichment_source", "status", "owner", "sla_due", "first_seen",
             "last_seen", "occurrences", "history")
PLAN_F = ("id", "workflow", "target", "department", "params", "plan_version", "plan_hash", "dry_run", "risk_tier", "created_by",
          "created_at", "expires_at", "status", "finding_id", "incident_id")
JOB_F = ("id", "plan_id", "idempotency_key", "status", "attempts", "lock_key", "requested_by", "created_at", "finished_at", "result")
JOB_STATUSES = ("queued", "running", "succeeded", "rolled_back", "needs_attention", "failed", "rejected")
INC_F = ("id", "title", "severity", "status", "owner", "runbook", "department", "timeline", "evidence_refs", "opened_at", "closed_at")


class Metrics:
    def __init__(self):
        self.requests = defaultdict(int)
        self.latency_sum = defaultdict(float)
        self.started = time.time()

    def render(self, extra: dict[str, float]) -> str:
        lines = ["# HELP cloudfortress_http_requests_total HTTP requests by route template and status",
                 "# TYPE cloudfortress_http_requests_total counter"]
        for (route, status), n in sorted(self.requests.items()):
            lines.append(f'cloudfortress_http_requests_total{{route="{route}",status="{status}"}} {n}')
        lines += ["# TYPE cloudfortress_http_request_seconds_sum counter"]
        for route, s in sorted(self.latency_sum.items()):
            lines.append(f'cloudfortress_http_request_seconds_sum{{route="{route}"}} {s:.6f}')
        lines += ["# TYPE cloudfortress_process_uptime_seconds gauge", f"cloudfortress_process_uptime_seconds {time.time() - self.started:.1f}"]
        for k, v in extra.items():
            lines += [f"# TYPE {k} gauge", f"{k} {v}"]
        return "\n".join(lines) + "\n"


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    db = Database(settings.database_url)
    db.create_all()
    lab = LabBackends.at(settings.lab_runtime_dir, settings.evidence_dir)
    ops_path = Path(settings.lab_runtime_dir) / ".operators.json"
    if settings.auth_mode == "sim":
        key = settings.sim_signing_key
        kp = Path(settings.lab_runtime_dir) / ".sim_signing_key"
        if not key:
            if not kp.exists():
                kp.write_text(secrets.token_urlsafe(48))
                kp.chmod(0o600)
            key = kp.read_text().strip()
        authority = SimAuthority(key, load_operators(ops_path), settings.oidc_audience, settings.token_ttl_seconds)
        verifier = authority
    else:
        authority = None
        verifier = OIDCVerifier(settings.oidc_issuer, settings.oidc_audience, jwks_url=settings.oidc_jwks_url)

    app = FastAPI(title="CloudFortress Control Plane", version=__version__,
                  docs_url="/api/docs", openapi_url="/api/openapi.json", redoc_url=None)
    app.state.settings, app.state.db, app.state.lab, app.state.authority = settings, db, lab, authority
    app.state.verifier, app.state.ops_path = verifier, ops_path
    metrics = Metrics()
    rate: dict[str, deque] = defaultdict(deque)

    app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origins, allow_credentials=False,
                       allow_methods=["GET", "POST", "PUT"], allow_headers=["Authorization", "Content-Type", "Idempotency-Key", "X-Correlation-ID"])

    @app.middleware("http")
    async def guard(request: Request, call_next):
        t0 = time.perf_counter()
        cid = request.headers.get("x-correlation-id", "")
        cid = cid if (cid.isalnum() and len(cid) <= 32) else uuid.uuid4().hex[:16]
        request.state.cid = cid
        client = request.client.host if request.client else "unknown"
        if request.url.path.startswith("/api/"):
            is_login = request.url.path.endswith("/auth/login")
            q = rate[(client, is_login)]
            now = time.monotonic()
            while q and now - q[0] > 60:
                q.popleft()
            limit = 10 if is_login else settings.rate_limit_per_minute
            if len(q) >= limit:
                return JSONResponse({"error": "rate_limited"}, status_code=429, headers={"Retry-After": "60"})
            q.append(now)
        try:
            resp = await call_next(request)
        except Exception:
            resp = JSONResponse({"error": "internal_error", "correlation_id": cid}, status_code=500)
        route = request.scope.get("route")
        tmpl = getattr(route, "path", "unmatched")
        metrics.requests[(tmpl, resp.status_code)] += 1
        metrics.latency_sum[tmpl] += time.perf_counter() - t0
        resp.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
                             "Cache-Control": "no-store", "X-Correlation-ID": cid,
                             "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
                                                        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
                             "Permissions-Policy": "camera=(), microphone=(), geolocation=()"})
        return resp

    @app.exception_handler(ServiceError)
    async def _svc(request, exc: ServiceError):
        return JSONResponse({"error": exc.msg}, status_code=exc.code)

    @app.exception_handler(WorkflowError)
    async def _wf(request, exc: WorkflowError):
        return JSONResponse({"error": exc.msg}, status_code=exc.code)

    # ---------------------------------------------------------------- deps
    def session():
        yield from db.session()

    def principal(request: Request, authorization: str = Header(default="")) -> Principal:
        if not authorization.startswith("Bearer ") or len(authorization) > 8192:
            raise HTTPException(401, "missing bearer token", headers={"WWW-Authenticate": "Bearer"})
        try:
            return app.state.verifier.verify(authorization[7:])
        except AuthError as e:
            raise HTTPException(401, str(e), headers={"WWW-Authenticate": "Bearer"}) from e

    def require(perm: str):
        def dep(p: Principal = Depends(principal)) -> Principal:
            if not p.can(perm):
                raise HTTPException(403, f"permission '{perm}' required")
            return p
        return dep

    def platform(request: Request, s=Depends(session)) -> Platform:
        return Platform(s, settings, lab, request.state.cid)

    def lab_only(p=Depends(require("lab_admin"))):
        if settings.profile != "simulation":
            raise HTTPException(404, "not found")
        return p

    def scoped(p: Principal, dept: str | None):
        if not p.in_scope(dept):
            raise HTTPException(404, "not found")

    # ---------------------------------------------------------------- public
    @app.get("/", include_in_schema=False)
    def root():
        return RedirectResponse("/ui/")

    @app.get("/api/v1/health")
    def health():
        return {"status": "ok", "version": __version__, "profile": settings.profile}

    @app.get("/api/v1/ready")
    def ready(s=Depends(session)):
        try:
            s.execute(select(func.count(SecurityControl.id))).scalar()
            return {"ready": True}
        except Exception:
            return JSONResponse({"ready": False}, status_code=503)

    @app.post("/api/v1/auth/login")
    def login(body: LoginIn, request: Request, s=Depends(session)):
        if settings.auth_mode != "sim" or settings.profile != "simulation":
            raise HTTPException(404, "not found")
        try:
            token = authority.login(body.username, body.password)
        except AuthError:
            audit.append(s, body.username, "auth.login_failed", "auth", request.state.cid, {})
            s.commit()
            raise HTTPException(401, "invalid credentials") from None
        audit.append(s, body.username, "auth.login", "auth", request.state.cid, {})
        s.commit()
        return {"access_token": token, "token_type": "bearer", "expires_in": settings.token_ttl_seconds, "mode": "simulation-only"}

    @app.get("/api/v1/me")
    def me(p: Principal = Depends(principal)):
        return {"sub": p.sub, "roles": sorted(p.roles), "departments": sorted(p.departments), "auth_mode": p.auth_mode,
                "profile": settings.profile}

    @app.get("/api/v1/metrics", response_class=PlainTextResponse)
    def prom(p: Principal = Depends(principal), s=Depends(session)):
        if not (p.roles & {"admin", "service", "auditor"}):
            raise HTTPException(403, "forbidden")
        extra = {"cloudfortress_assets_total": s.scalar(select(func.count(Asset.id))) or 0,
                 "cloudfortress_findings_open": s.scalar(select(func.count(Finding.id)).where(Finding.status.in_(("open", "reopened", "in_remediation")))) or 0,
                 "cloudfortress_jobs_needs_attention": s.scalar(select(func.count(Job.id)).where(Job.status == "needs_attention")) or 0}
        return metrics.render(extra)

    # ---------------------------------------------------------------- overview
    @app.get("/api/v1/status")
    def status(p=Depends(require("read")), pl: Platform = Depends(platform)):
        s = pl.db
        last = s.execute(select(ControlEvaluation.run_id).order_by(ControlEvaluation.id.desc()).limit(1)).scalar_one_or_none()
        cov = None
        if last:
            evs = [{"status": e.status, "control_id": e.control_id} for e in s.execute(select(ControlEvaluation).where(ControlEvaluation.run_id == last)).scalars()]
            cov = coverage(evs)
        findings = [f for f in s.execute(select(Finding)).scalars() if p.in_scope(f.department)]
        assets = [a for a in s.execute(select(Asset)).scalars() if p.in_scope(a.department)]
        return {"profile": settings.profile, "source_class_default": "SIMULATED" if settings.profile == "simulation" else "LIVE_LOCAL",
                "sim_clock": pl.env.state["clock"], "assets": {"total": len(assets),
                "simulated": sum(a.runtime_class == "SIMULATED" for a in assets), "live_local": sum(a.runtime_class == "LIVE_LOCAL" for a in assets)},
                "last_assessment": last, "coverage": cov,
                "findings": {st: sum(f.status == st for f in findings) for st in ("open", "reopened", "in_remediation", "closed", "excepted")},
                "incidents_open": s.scalar(select(func.count(Incident.id)).where(Incident.status != "closed")),
                "jobs": {st: s.scalar(select(func.count(Job.id)).where(Job.status == st)) for st in JOB_STATUSES},
                "plans_pending_approval": s.scalar(select(func.count(RemediationPlan.id)).where(RemediationPlan.status == "pending_approval"))}

    # ---------------------------------------------------------------- inventory
    @app.get("/api/v1/assets")
    def assets(p=Depends(require("read")), s=Depends(session), q: str = Query("", max_length=64), department: str | None = None,
               zone: str | None = None, asset_type: str | None = None, offset: int = Query(0, ge=0), limit: int = Query(50, ge=1, le=500)):
        items = [row(a, *ASSET_F) for a in s.execute(select(Asset).order_by(Asset.id)).scalars()
                 if p.in_scope(a.department) and (not department or a.department == department) and (not zone or a.zone == zone)
                 and (not asset_type or a.asset_type == asset_type) and (q.lower() in (a.name + a.id).lower())]
        return page(items, offset, limit)

    @app.get("/api/v1/assets/{asset_id}")
    def asset(asset_id: str, p=Depends(require("read")), s=Depends(session)):
        a = s.get(Asset, asset_id)
        if a is None:
            raise HTTPException(404, "not found")
        scoped(p, a.department)
        fs = [row(f, "id", "title", "status", "severity") for f in s.execute(select(Finding).where(Finding.asset_id == a.id)).scalars()]
        return {**row(a, *ASSET_F), "findings": fs}

    @app.post("/api/v1/inventory/sync")
    def inv_sync(p=Depends(require("inventory_write")), pl=Depends(platform)):
        return pl.sync_inventory(p.sub)

    @app.post("/api/v1/inventory/import")
    def inv_import(body: ImportIn, p=Depends(require("inventory_write")), pl=Depends(platform)):
        return pl.import_inventory(p.sub, body.format, body.content)

    @app.get("/api/v1/inventory/issues")
    def inv_issues(p=Depends(require("read")), pl=Depends(platform)):
        return pl.inventory_issues()

    @app.get("/api/v1/identities")
    def identities(p=Depends(require("read")), s=Depends(session), offset: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=500)):
        items = [row(i, "id", "username", "kind", "department", "owner", "status", "groups", "attributes")
                 for i in s.execute(select(Identity).order_by(Identity.id)).scalars() if p.in_scope(i.department)]
        return page(items, offset, limit)

    @app.get("/api/v1/grants")
    def grants(p=Depends(require("read")), s=Depends(session)):
        return {"items": [row(g, "id", "identity_id", "resource", "privileged", "approval_ref", "expires_at")
                          for g in s.execute(select(AccessGrant)).scalars()]}

    # ---------------------------------------------------------------- controls & assessments
    @app.get("/api/v1/controls")
    def controls(p=Depends(require("read"))):
        cat = load_catalog()
        return {"catalog_version": cat["catalog_version"], "catalog_sha256": cat["catalog_sha256"], "items": cat["controls"]}

    @app.post("/api/v1/assessments")
    def run_assessment(p=Depends(require("assess")), pl=Depends(platform)):
        return pl.assess(p.sub)

    @app.get("/api/v1/assessments")
    def runs(p=Depends(require("read")), s=Depends(session)):
        rs = s.execute(select(ControlEvaluation.run_id, func.min(ControlEvaluation.evaluated_at), func.count(ControlEvaluation.id))
                       .group_by(ControlEvaluation.run_id).order_by(func.min(ControlEvaluation.id).desc())).all()
        return {"items": [{"run_id": r[0], "evaluated_at": r[1].isoformat(), "evaluations": r[2]} for r in rs]}

    @app.get("/api/v1/evaluations")
    def evaluations(p=Depends(require("read")), s=Depends(session), run_id: str | None = None, status_: str | None = Query(None, alias="status"),
                    control_id: str | None = None, offset: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=1000)):
        if run_id is None:
            run_id = s.execute(select(ControlEvaluation.run_id).order_by(ControlEvaluation.id.desc()).limit(1)).scalar_one_or_none()
        stmt = select(ControlEvaluation).where(ControlEvaluation.run_id == run_id)
        items = [row(e, "control_id", "control_version", "subject", "status", "reason", "source_class", "evidence_id", "evaluated_at")
                 for e in s.execute(stmt).scalars() if (not status_ or e.status == status_) and (not control_id or e.control_id == control_id)]
        out = page(items, offset, limit)
        out["run_id"] = run_id
        out["coverage"] = coverage([{"status": i["status"], "control_id": i["control_id"]} for i in items]) if items else None
        return out

    # ---------------------------------------------------------------- findings & risk
    def _latest_risk(s, fid):
        r = s.execute(select(RiskAssessment).where(RiskAssessment.finding_id == fid).order_by(RiskAssessment.id.desc()).limit(1)).scalar_one_or_none()
        return None if r is None else {"score": r.score, "priority": r.priority, "components": r.components, "policy_version": r.policy_version}

    @app.get("/api/v1/findings")
    def findings(p=Depends(require("read")), s=Depends(session), status_: str | None = Query(None, alias="status"), priority: str | None = None,
                 source: str | None = None, department: str | None = None, offset: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=1000)):
        items = []
        for f in s.execute(select(Finding)).scalars():
            if not p.in_scope(f.department) or (status_ and f.status != status_) or (source and f.source != source) or (department and f.department != department):
                continue
            r = _latest_risk(s, f.id)
            if priority and (r is None or r["priority"] != priority):
                continue
            a = s.get(Asset, f.asset_id) if f.asset_id else None
            items.append({**row(f, *FINDING_F), "risk": r, "score": r["score"] if r else 0, "criticality": a.criticality if a else 0})
        items.sort(key=sort_key)
        return page(items, offset, limit)

    @app.get("/api/v1/findings/{fid}")
    def finding(fid: str, p=Depends(require("read")), s=Depends(session)):
        f = s.get(Finding, fid)
        if f is None:
            raise HTTPException(404, "not found")
        scoped(p, f.department)
        hist = [{"score": r.score, "priority": r.priority, "components": r.components, "at": r.computed_at.isoformat()}
                for r in s.execute(select(RiskAssessment).where(RiskAssessment.finding_id == fid).order_by(RiskAssessment.id)).scalars()]
        return {**row(f, *FINDING_F), "raw_evidence": f.raw_evidence, "risk_history": hist}

    @app.post("/api/v1/findings/import")
    def import_findings(body: ImportIn, p=Depends(require("ingest")), pl=Depends(platform)):
        return pl.ingest_report(p.sub, body.format, body.content)

    @app.post("/api/v1/scans/{asset_name}")
    def scan(asset_name: str, p=Depends(require("assess")), pl=Depends(platform)):
        from ..integrations.scope import OutOfScope
        try:
            report = pl.simulated_scan(asset_name)
        except (OutOfScope, KeyError) as e:
            raise HTTPException(422, f"target rejected: {e}") from e
        return pl.ingest_report(p.sub, "greenbone-xml", report, source_class="SIMULATED")

    @app.post("/api/v1/findings/{fid}/triage")
    def triage_finding(fid: str, body: dict, p=Depends(require("assess")), pl=Depends(platform)):
        f = pl.triage_finding(p, fid, str(body.get("owner", ""))[:64], str(body.get("note", "")))
        return row(f, *FINDING_F)

    @app.post("/api/v1/findings/{fid}/verify")
    def verify_finding(fid: str, p=Depends(require("assess")), pl=Depends(platform)):
        f = pl.db.get(Finding, fid)
        if f is None:
            raise HTTPException(404, "not found")
        scoped(p, f.department)
        return pl.verify_finding(p.sub, fid)

    @app.post("/api/v1/targets/validate")
    def validate_target(body: dict, p=Depends(require("assess")), pl=Depends(platform)):
        from ..integrations.scope import OutOfScope, guard_from_state
        try:
            return {"in_scope": True, **guard_from_state(pl.env.state).validate(str(body.get("target", ""))[:512])}
        except OutOfScope as e:
            return JSONResponse({"in_scope": False, "error": str(e)}, status_code=422)

    # ---------------------------------------------------------------- events & incidents
    @app.post("/api/v1/events")
    def events_in(body: list[dict], p=Depends(require("ingest")), pl=Depends(platform)):
        if len(body) > 1000:
            raise HTTPException(413, "too many events")
        return pl.ingest_events(p.sub, body)

    @app.get("/api/v1/events")
    def events(p=Depends(require("read")), s=Depends(session), category: str | None = None, offset: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=1000)):
        items = [row(e, "id", "category", "source", "source_ts", "ingest_ts", "asset_id", "correlation_id", "severity", "payload", "alert_count")
                 for e in s.execute(select(Event).order_by(Event.source_ts.desc())).scalars() if not category or e.category == category]
        return page(items, offset, limit)

    @app.post("/api/v1/monitor")
    def monitor(p=Depends(require("assess")), pl=Depends(platform)):
        return pl.monitor(p.sub)

    @app.post("/api/v1/dlp/canary")
    def dlp_canary(body: dict, p=Depends(lab_only), pl=Depends(platform)):
        return pl.place_canary(p.sub, str(body.get("path", "")))

    @app.post("/api/v1/dlp/scan")
    def dlp_scan(p=Depends(require("assess")), pl=Depends(platform)):
        return pl.dlp_scan(p.sub)

    @app.get("/api/v1/incidents")
    def incidents(p=Depends(require("read")), s=Depends(session)):
        return {"items": [row(i, *INC_F) for i in s.execute(select(Incident).order_by(Incident.opened_at.desc())).scalars() if p.in_scope(i.department)]}

    @app.post("/api/v1/incidents")
    def incident_new(body: IncidentIn, p=Depends(require("incident")), pl=Depends(platform)):
        scoped(p, body.department)
        if body.runbook not in {r["id"] for r in _runbooks()}:
            raise HTTPException(422, "unknown runbook")
        inc = Incident(id=f"INC-{uuid.uuid4().hex[:10]}", title=body.title, severity=body.severity, status="triage", owner=None,
                       runbook=body.runbook, department=body.department, timeline=[{"at": pl.env.now.isoformat(), "entry": "opened", "by": p.sub}],
                       evidence_refs=[], opened_at=pl.now_naive())
        pl.db.add(inc)
        audit.append(pl.db, p.sub, "incident.open", inc.id, pl.cid, {})
        pl.db.commit()
        return row(inc, *INC_F)

    @app.post("/api/v1/incidents/{iid}/{action}")
    def incident_act(iid: str, action: str, body: dict | None = None, p=Depends(require("incident")), pl=Depends(platform)):
        return row(pl.incident_action(p, iid, action, body or {}), *INC_F)

    def _runbooks():
        d = ROOT / "security" / "runbooks"
        return [yaml.safe_load(f.read_text()) for f in sorted(d.glob("*.yaml"))]

    @app.get("/api/v1/runbooks")
    def runbooks(p=Depends(require("read"))):
        return {"items": _runbooks()}

    # ---------------------------------------------------------------- workflows / plans / jobs
    @app.get("/api/v1/workflows")
    def workflows(p=Depends(require("read"))):
        return {"items": [w.describe() for w in WORKFLOWS.values()]}

    @app.post("/api/v1/plans")
    def plan_new(body: PlanIn, p=Depends(require("plan")), pl=Depends(platform)):
        return row(pl.jobs.create_plan(p, body.workflow, body.target, body.params, body.finding_id, body.incident_id), *PLAN_F)

    @app.get("/api/v1/plans")
    def plans(p=Depends(require("read")), s=Depends(session), status_: str | None = Query(None, alias="status")):
        return {"items": [row(x, *PLAN_F) for x in s.execute(select(RemediationPlan).order_by(RemediationPlan.created_at.desc())).scalars()
                          if p.in_scope(x.department) and (not status_ or x.status == status_)]}

    @app.get("/api/v1/plans/{pid}")
    def plan_get(pid: str, p=Depends(require("read")), s=Depends(session)):
        x = s.get(RemediationPlan, pid)
        if x is None:
            raise HTTPException(404, "not found")
        scoped(p, x.department)
        aps = [row(a, "id", "plan_version", "plan_hash", "approver", "decision", "comment", "decided_at")
               for a in s.execute(select(Approval).where(Approval.plan_id == pid)).scalars()]
        return {**row(x, *PLAN_F), "approvals": aps}

    @app.put("/api/v1/plans/{pid}")
    def plan_revise(pid: str, body: PlanRevision, p=Depends(require("plan")), pl=Depends(platform)):
        return row(pl.jobs.revise_plan(p, pid, body.params), *PLAN_F)

    @app.post("/api/v1/plans/{pid}/approvals")
    def plan_approve(pid: str, body: ApprovalIn, p=Depends(require("approve")), pl=Depends(platform)):
        a = pl.jobs.approve(p, pid, body.plan_version, body.plan_hash, body.decision, body.comment)
        return row(a, "id", "plan_id", "plan_version", "plan_hash", "approver", "decision", "decided_at")

    @app.post("/api/v1/plans/{pid}/execute")
    def plan_execute(pid: str, idempotency_key: str = Header(default="", alias="Idempotency-Key"), wait: bool = True,
                     p=Depends(require("execute")), pl=Depends(platform)):
        job, created = pl.jobs.submit(p, pid, idempotency_key)
        if created and wait:
            pl.jobs.execute(job)
        return JSONResponse({**row(job, *JOB_F), "created": created}, status_code=201 if created else 200)

    @app.post("/api/v1/worker/run")
    def worker(recover: bool = False, p=Depends(require("execute")), pl=Depends(platform)):
        return {"recovered": pl.jobs.recover_stale() if recover else [], "executed": pl.jobs.run_pending()}

    @app.get("/api/v1/jobs")
    def jobs(p=Depends(require("read")), s=Depends(session)):
        out = []
        for j in s.execute(select(Job).order_by(Job.created_at.desc())).scalars():
            pln = s.get(RemediationPlan, j.plan_id)
            if p.in_scope(pln.department):
                out.append({**row(j, *JOB_F), "workflow": pln.workflow, "target": pln.target})
        return {"items": out}

    @app.get("/api/v1/jobs/{jid}")
    def job(jid: str, p=Depends(require("read")), s=Depends(session)):
        j = s.get(Job, jid)
        if j is None:
            raise HTTPException(404, "not found")
        pln = s.get(RemediationPlan, j.plan_id)
        scoped(p, pln.department)
        steps = [row(x, "seq", "name", "status", "detail", "at") for x in s.execute(select(JobStep).where(JobStep.job_id == jid).order_by(JobStep.seq)).scalars()]
        rbs = [row(x, "strategy", "outcome", "detail", "at") for x in s.execute(select(RollbackRecord).where(RollbackRecord.job_id == jid)).scalars()]
        return {**row(j, *JOB_F), "workflow": pln.workflow, "target": pln.target, "steps": steps, "rollbacks": rbs}

    # ---------------------------------------------------------------- exceptions
    @app.get("/api/v1/exceptions")
    def exceptions(p=Depends(require("read")), s=Depends(session)):
        return {"items": [row(e, "id", "control_id", "subject", "owner", "requested_by", "approved_by", "justification", "expires_at", "status")
                          for e in s.execute(select(PolicyException)).scalars()]}

    @app.post("/api/v1/exceptions")
    def exception_new(body: ExceptionIn, p=Depends(require("exception_request")), pl=Depends(platform)):
        e = pl.request_exception(p, body.control_id, body.subject, body.owner, body.justification, body.days)
        return row(e, "id", "control_id", "subject", "status", "expires_at")

    @app.post("/api/v1/exceptions/{eid}/decision")
    def exception_decide(eid: str, body: dict, p=Depends(require("exception_approve")), pl=Depends(platform)):
        e = pl.decide_exception(p, eid, bool(body.get("approve")))
        return row(e, "id", "status", "approved_by")

    # ---------------------------------------------------------------- integrations, evidence, audit
    @app.get("/api/v1/integrations")
    def integrations(p=Depends(require("read"))):
        return yaml.safe_load((ROOT / "integrations" / "manifest.yaml").read_text())

    @app.get("/api/v1/evidence")
    def evidence(p=Depends(require("read")), s=Depends(session), offset: int = Query(0, ge=0), limit: int = Query(100, ge=1, le=1000)):
        items = [row(e, "id", "kind", "source_class", "sha256", "path", "created_at", "meta") for e in s.execute(select(Evidence).order_by(Evidence.created_at.desc())).scalars()]
        return page(items, offset, limit)

    @app.get("/api/v1/evidence/{eid}/verify")
    def evidence_verify(eid: str, p=Depends(require("read")), pl=Depends(platform)):
        e = pl.db.get(Evidence, eid)
        if e is None:
            raise HTTPException(404, "not found")
        actual = pl.evidence.verify(e)
        return {"id": eid, "recorded": e.sha256, "actual": actual, "match": actual == e.sha256}

    @app.get("/api/v1/audit")
    def audit_list(p=Depends(require("read_audit")), s=Depends(session), offset: int = Query(0, ge=0), limit: int = Query(200, ge=1, le=2000)):
        items = [row(a, "seq", "at", "actor", "action", "target", "correlation_id", "detail", "hash") for a in s.execute(select(AuditEvent).order_by(AuditEvent.seq.desc())).scalars()]
        return page(items, offset, limit)

    @app.get("/api/v1/audit/verify")
    def audit_verify(p=Depends(require("read_audit")), s=Depends(session)):
        return audit.verify_chain(s)

    @app.get("/api/v1/reports/summary")
    def report(p=Depends(require("report")), pl=Depends(platform), fmt: str = Query("json", pattern="^(json|csv|md)$")):
        from ..reporting import summary
        data = summary(pl, p)
        if fmt == "json":
            return data
        if fmt == "csv":
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["finding_id", "subject", "department", "severity", "status", "priority", "score", "source_class"])
            for f in data["findings"]:
                w.writerow([f["id"], f["subject"], f["department"], f["severity"], f["status"], f["priority"], f["score"], f["source_class"]])
            return PlainTextResponse(buf.getvalue(), media_type="text/csv")
        from ..reporting import to_markdown
        return PlainTextResponse(to_markdown(data), media_type="text/markdown")

    # ---------------------------------------------------------------- lab (simulation only)

    @app.post("/api/v1/lab/seed")
    def lab_seed(reset: bool = False, p=Depends(lab_only), pl=Depends(platform)):
        return pl.seed(p.sub, reset=reset)

    @app.get("/api/v1/lab/faults")
    def lab_faults(p=Depends(lab_only)):
        return {"items": sorted(FAULTS)}

    @app.post("/api/v1/lab/faults")
    def lab_fault(body: FaultIn, p=Depends(lab_only), pl=Depends(platform)):
        if body.fault not in FAULTS:
            raise HTTPException(422, "unknown fault")
        apply_fault(body.fault, pl.env.state, None)
        pl.env.save()
        audit.append(pl.db, p.sub, "lab.fault", body.fault, pl.cid, {})
        pl.db.commit()
        return {"applied": body.fault, "source_class": "SIMULATED"}

    @app.post("/api/v1/lab/clock")
    def lab_clock(body: ClockIn, p=Depends(lab_only), pl=Depends(platform)):
        pl.env.advance(body.seconds)
        pl.env.save()
        return {"clock": pl.env.state["clock"]}

    @app.post("/api/v1/lab/hooks")
    def lab_hooks(body: HooksIn, p=Depends(lab_only), pl=Depends(platform)):
        pl.env.state["lab_hooks"] = body.model_dump()
        pl.env.save()
        audit.append(pl.db, p.sub, "lab.hooks", "environment", pl.cid, body.model_dump())
        pl.db.commit()
        return pl.env.state["lab_hooks"]

    @app.get("/api/v1/lab/topology")
    def topology(p=Depends(require("read")), pl=Depends(platform)):
        n = pl.env.state["network"]
        return {"zones": n["zones"], "rules": n["rules"], "baseline_rules": n["baseline_rules"],
                "assets": [{"name": a["name"], "zone": a["zone"], "ip": a["ip"], "runtime_class": a["runtime_class"]} for a in pl.env.state["assets"]],
                "vpn_peers": pl.env.state["vpn_peers"]}

    ui = ROOT / "frontend" / "dist"
    if ui.exists():
        app.mount("/ui", StaticFiles(directory=ui, html=True), name="ui")
    return app
