"""Remediation orchestration: plan -> approve -> queue -> execute -> independent verify -> rollback/escalate."""
from __future__ import annotations

import copy
import hashlib
import json
import time
import uuid
from datetime import timedelta

from sqlalchemy import select

from ..evidence import audit
from ..models import Approval, Incident, Job, JobStep, RemediationPlan, RollbackRecord
from ..workflows.base import PrereqError, TransientError, WorkContext
from ..workflows.catalog import WORKFLOWS


class WorkflowError(Exception):
    def __init__(self, code: int, msg: str):
        super().__init__(msg)
        self.code, self.msg = code, msg


def _hash(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()


class Orchestrator:
    def __init__(self, platform):
        self.p = platform

    # ------------------------------------------------------------------ plans
    def _wctx(self):
        return WorkContext(env=self.p.env, db=self.p.db, now=self.p.env.now, lab=self.p.lab, settings=self.p.settings)

    def _compute(self, wf, target, params):
        ctx = self._wctx()
        try:
            wf.prerequisites(ctx, target, params)
            changes = wf.changes(ctx, target, params)
            dept = wf.department(ctx, target)
        except KeyError as e:
            raise WorkflowError(404, f"target not found: {e}") from e
        except PrereqError as e:
            raise WorkflowError(422, f"prerequisite failed: {e}") from e
        return changes, dept

    def create_plan(self, principal, workflow: str, target: str, params: dict, finding_id=None, incident_id=None) -> RemediationPlan:
        wf = WORKFLOWS.get(workflow)
        if wf is None:
            raise WorkflowError(404, "unknown workflow")
        changes, dept = self._compute(wf, target, params)
        if not principal.in_scope(dept):
            raise WorkflowError(403, "target outside your department scope")
        if not any(c.get("items") or "from" in c or "to" in c for c in changes):
            raise WorkflowError(409, "no changes required")
        now = self.p.now_naive()
        plan = RemediationPlan(id=f"PLN-{uuid.uuid4().hex[:12]}", workflow=workflow, target=target, department=dept,
                               params=params, plan_version=1, dry_run={"changes": changes, **wf.describe()},
                               risk_tier=wf.risk_tier, created_by=principal.sub, created_at=now,
                               expires_at=now + timedelta(seconds=self.p.settings.plan_ttl_seconds), status="pending_approval",
                               finding_id=finding_id, incident_id=incident_id, plan_hash="")
        plan.plan_hash = _hash({"wf": workflow, "t": target, "p": params, "c": changes, "v": 1})
        self.p.db.add(plan)
        audit.append(self.p.db, principal.sub, "plan.create", plan.id, self.p.cid, {"hash": plan.plan_hash, "workflow": workflow})
        self.p.db.commit()
        return plan

    def revise_plan(self, principal, plan_id: str, params: dict) -> RemediationPlan:
        plan = self._plan(plan_id, principal)
        if plan.status not in ("pending_approval", "approved"):
            raise WorkflowError(409, f"plan is {plan.status}")
        changes, _ = self._compute(WORKFLOWS[plan.workflow], plan.target, params)
        plan.params, plan.plan_version = params, plan.plan_version + 1
        plan.dry_run = {**plan.dry_run, "changes": changes}
        plan.plan_hash = _hash({"wf": plan.workflow, "t": plan.target, "p": params, "c": changes, "v": plan.plan_version})
        plan.status = "pending_approval"  # previous approvals bound to the old version/hash no longer match
        audit.append(self.p.db, principal.sub, "plan.revise", plan.id, self.p.cid, {"version": plan.plan_version, "hash": plan.plan_hash})
        self.p.db.commit()
        return plan

    def _plan(self, plan_id, principal) -> RemediationPlan:
        plan = self.p.db.get(RemediationPlan, plan_id)
        if plan is None or not principal.in_scope(plan.department):
            raise WorkflowError(404, "plan not found")  # do not leak existence across departments
        return plan

    def approve(self, principal, plan_id: str, plan_version: int, plan_hash: str, decision: str = "approve", comment: str = "") -> Approval:
        if not principal.can("approve"):
            raise WorkflowError(403, "approver role required")
        plan = self._plan(plan_id, principal)
        if plan.created_by == principal.sub:
            raise WorkflowError(403, "separation of duties: plan author cannot approve")
        if plan.status != "pending_approval":
            raise WorkflowError(409, f"plan is {plan.status}")
        if self.p.now_naive() > plan.expires_at:
            plan.status = "expired"
            self.p.db.commit()
            raise WorkflowError(409, "plan expired")
        if plan_version != plan.plan_version or plan_hash != plan.plan_hash:
            raise WorkflowError(409, "approval does not match current plan version/hash")
        if decision not in ("approve", "reject"):
            raise WorkflowError(422, "decision must be approve|reject")
        ap = Approval(id=f"APR-{uuid.uuid4().hex[:12]}", plan_id=plan.id, plan_version=plan.plan_version, plan_hash=plan.plan_hash,
                      approver=principal.sub, decision=decision, comment=comment[:500], decided_at=self.p.now_naive())
        plan.status = "approved" if decision == "approve" else "rejected"
        self.p.db.add(ap)
        audit.append(self.p.db, principal.sub, f"plan.{decision}", plan.id, self.p.cid, {"version": plan.plan_version, "hash": plan.plan_hash})
        self.p.db.commit()
        return ap

    def _valid_approval(self, plan) -> Approval | None:
        for ap in self.p.db.execute(select(Approval).where(Approval.plan_id == plan.id).order_by(Approval.decided_at.desc())).scalars():
            if ap.decision == "approve" and ap.plan_version == plan.plan_version and ap.plan_hash == plan.plan_hash:
                return ap
        return None

    # ------------------------------------------------------------------ jobs
    def submit(self, principal, plan_id: str, idempotency_key: str) -> tuple[Job, bool]:
        if not principal.can("execute"):
            raise WorkflowError(403, "operator role required")
        if not idempotency_key or len(idempotency_key) > 128:
            raise WorkflowError(422, "Idempotency-Key header required (<=128 chars)")
        existing = self.p.db.execute(select(Job).where(Job.idempotency_key == idempotency_key)).scalar_one_or_none()
        if existing:
            if existing.plan_id != plan_id:
                raise WorkflowError(409, "idempotency key reused for a different plan")
            return existing, False
        plan = self._plan(plan_id, principal)
        if self.p.now_naive() > plan.expires_at:
            plan.status = "expired"
            self.p.db.commit()
            raise WorkflowError(409, "plan expired")
        wf = WORKFLOWS[plan.workflow]
        ap = self._valid_approval(plan)
        auto = wf.pre_approved and plan.risk_tier == "low" and self.p.settings.profile == "simulation"
        if plan.status not in ("approved",) and not (auto and plan.status == "pending_approval"):
            raise WorkflowError(409, f"plan not executable (status {plan.status})")
        if ap is None and not auto:
            raise WorkflowError(409, "no valid approval for current plan version")
        if ap is not None and ap.approver == principal.sub:
            raise WorkflowError(403, "separation of duties: approver cannot execute")
        lock = f"{plan.workflow.split('-')[0]}:{plan.target}" if wf.target_kind != "environment" else f"env:{plan.workflow}"
        lock = f"target:{plan.target}"
        busy = self.p.db.execute(select(Job).where(Job.lock_key == lock, Job.status.in_(("queued", "running")))).first()
        if busy:
            raise WorkflowError(409, "another change for this target is in progress")
        job = Job(id=f"JOB-{uuid.uuid4().hex[:12]}", plan_id=plan.id, idempotency_key=idempotency_key, status="queued",
                  lock_key=lock, requested_by=principal.sub, created_at=self.p.now_naive(),
                  result={"approval": ap.id if ap else "policy:pre-approved-low-risk", "plan_version": plan.plan_version})
        plan.status = "queued"
        self.p.db.add(job)
        audit.append(self.p.db, principal.sub, "job.submit", job.id, self.p.cid, {"plan": plan.id, "approval": job.result["approval"]})
        self.p.db.commit()
        return job, True

    def _step(self, job, seq, name, status, detail=None):
        self.p.db.add(JobStep(job_id=job.id, seq=seq, name=name, status=status, detail=detail or {}, at=self.p.now_naive()))
        self.p.db.flush()

    def run_pending(self, limit: int = 20) -> list[str]:
        done = []
        for job in list(self.p.db.execute(select(Job).where(Job.status == "queued").order_by(Job.created_at)).scalars())[:limit]:
            self.execute(job)
            done.append(job.id)
        return done

    def recover_stale(self) -> list[str]:
        """Jobs left 'running' by a crashed worker are never blindly re-run: they need attention."""
        out = []
        for job in self.p.db.execute(select(Job).where(Job.status == "running")).scalars():
            job.status = "needs_attention"
            job.result = {**job.result, "reason": "worker interrupted; state must be reviewed"}
            out.append(job.id)
        self.p.db.commit()
        return out

    def execute(self, job: Job) -> Job:
        env, plan = self.p.env, self.p.db.get(RemediationPlan, job.plan_id)
        wf = WORKFLOWS[plan.workflow]
        hooks = env.state.get("lab_hooks", {})
        seq = 0
        job.status, job.attempts = "running", job.attempts
        plan.status = "running"
        self.p.db.commit()
        ctx = self._wctx()

        def step(name, status, detail=None):
            nonlocal seq
            seq += 1
            self._step(job, seq, name, status, detail)

        # 1. revalidate plan against current state (prevents executing a changed/stale plan)
        try:
            changes, _ = self._compute(wf, plan.target, plan.params)
        except WorkflowError as e:
            return self._finish(job, plan, "rejected", {"reason": e.msg}, step)
        cur_hash = _hash({"wf": plan.workflow, "t": plan.target, "p": plan.params, "c": changes, "v": plan.plan_version})
        if cur_hash != plan.plan_hash:
            step("revalidate", "failed", {"reason": "target state changed since approval"})
            plan.status = "stale"
            return self._finish(job, plan, "rejected", {"reason": "plan stale: target changed since approval"}, step)
        step("revalidate", "ok", {"plan_hash": cur_hash})
        before = wf.snapshot(ctx, plan.target, plan.params)
        state_before = copy.deepcopy(env.state)
        step("snapshot", "ok", {"keys": sorted(before)[:10] if isinstance(before, dict) else []})

        # 2. apply with bounded retry on transient errors
        result = None
        for attempt in range(1, self.p.settings.job_max_attempts + 1):
            job.attempts = attempt
            try:
                if hooks.get("transient_failures", 0) > 0:
                    hooks["transient_failures"] -= 1
                    raise TransientError("connector timeout (injected)")
                t0 = time.perf_counter()
                result = wf.apply(ctx, plan.target, plan.params)
                if time.perf_counter() - t0 > wf.timeout_s:
                    raise RuntimeError("step exceeded timeout")
                step("apply", "ok", {"attempt": attempt, **{k: v for k, v in result.items() if k != "secret"}})
                break
            except TransientError as e:
                step("apply", "retry", {"attempt": attempt, "error": str(e)})
                time.sleep(min(0.05 * 2 ** attempt, 0.5))
            except Exception as e:  # non-transient apply failure
                step("apply", "failed", {"attempt": attempt, "error": f"{type(e).__name__}: {e}"})
                result = None
                break
        if result is None:
            env.state = state_before
            env.state.setdefault("lab_hooks", {}).update(transient_failures=hooks.get("transient_failures", 0))
            self._log_change(job, "failed", False, "aborted_before_change")
            env.save()
            return self._finish(job, plan, "failed", {"reason": "apply failed; no change persisted"}, step)

        # 3. independent postcondition
        if plan.workflow in hooks.get("fail_postcondition", []):
            ok, msg = False, "injected postcondition failure"
            hooks["fail_postcondition"] = [w for w in hooks["fail_postcondition"] if w != plan.workflow]
        else:
            ok, msg = wf.postcondition(ctx, plan.target, plan.params)
        step("verify", "ok" if ok else "failed", {"detail": msg})
        if ok:
            self._log_change(job, "succeeded", True, None)
            env.save()
            self._record_evidence(job, plan, before, result, msg)
            return self._finish(job, plan, "succeeded", {"verification": msg, **result}, step)

        # 4. rollback / compensation
        if not wf.reversible or plan.workflow in hooks.get("fail_rollback", []):
            reason = "irreversible workflow" if not wf.reversible else "injected rollback failure"
            self.p.db.add(RollbackRecord(job_id=job.id, strategy=wf.rollback_strategy[:32], outcome="not_possible",
                                         detail={"reason": reason}, at=self.p.now_naive()))
            step("rollback", "skipped", {"reason": reason})
            self._log_change(job, "failed", False, None, escalated=True)
            env.save()
            inc = self._escalate(job, plan, msg)
            return self._finish(job, plan, "needs_attention", {"verification": msg, "escalated_incident": inc}, step)
        try:
            rb = wf.rollback(ctx, plan.target, plan.params, before)
            recheck = wf.snapshot(ctx, plan.target, plan.params) == before
            outcome = "rolled_back" if recheck else "rollback_unverified"
        except Exception as e:
            rb, outcome = {"error": str(e)}, "rollback_failed"
        self.p.db.add(RollbackRecord(job_id=job.id, strategy="restore_before_state", outcome=outcome, detail=rb, at=self.p.now_naive()))
        step("rollback", "ok" if outcome == "rolled_back" else "failed", {"outcome": outcome, "recheck_equals_before": outcome == "rolled_back"})
        self._log_change(job, "rolled_back" if outcome == "rolled_back" else "failed", False,
                         outcome, escalated=outcome != "rolled_back")
        env.save()
        if outcome != "rolled_back":
            inc = self._escalate(job, plan, msg)
            return self._finish(job, plan, "needs_attention", {"verification": msg, "rollback": outcome, "escalated_incident": inc}, step)
        return self._finish(job, plan, "rolled_back", {"verification": msg, "rollback": outcome}, step)

    def _log_change(self, job, status, verified, rollback_outcome, escalated=False):
        entry = {"id": job.id, "approval_id": job.result.get("approval"), "status": status, "verified": verified}
        if rollback_outcome:
            entry["rollback_outcome"] = rollback_outcome
        if escalated:
            entry["escalated"] = True
        self.p.env.state["change_log"].append(entry)

    def _escalate(self, job, plan, msg) -> str:
        inc = Incident(id=f"INC-{uuid.uuid4().hex[:10]}", title=f"Remediation {plan.workflow} on {plan.target} needs attention",
                       severity="high", status="open", owner=None, runbook="RB-07-misconfiguration-drift", department=plan.department,
                       timeline=[{"at": self.p.env.now.isoformat(), "entry": f"job {job.id} failed verification: {msg}"}],
                       evidence_refs=[job.id], opened_at=self.p.now_naive())
        self.p.db.add(inc)
        return inc.id

    def _record_evidence(self, job, plan, before, result, msg):
        ev = self.p.evidence.put(self.p.db, "remediation", {"job": job.id, "plan": plan.id, "workflow": plan.workflow,
                                                           "target": plan.target, "changes": plan.dry_run["changes"],
                                                           "result": result, "verification": msg},
                                 source_class=result.get("source_class", "SIMULATED"), at=self.p.now_naive(),
                                 known_secrets=self.p.lab.secrets.all_values())
        job.result = {**job.result, "evidence": ev.id}

    def _finish(self, job, plan, status, detail, step):
        step("finish", status, {})
        job.status, job.finished_at = status, self.p.now_naive()
        job.result = {**job.result, **{k: v for k, v in detail.items() if k != "secret"}}
        plan.status = {"succeeded": "executed", "rolled_back": "rolled_back", "needs_attention": "needs_attention",
                       "failed": "failed", "rejected": plan.status if plan.status == "stale" else "rejected"}[status]
        audit.append(self.p.db, "worker", f"job.{status}", job.id, self.p.cid, {"plan": plan.id})
        self.p.db.commit()
        return job
