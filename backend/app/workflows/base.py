from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


class PrereqError(Exception):
    pass


class TransientError(Exception):
    """Retryable connector failure (timeout, 503)."""


@dataclass
class WorkContext:
    env: Any            # SimEnvironment
    db: Any             # Session
    now: datetime
    lab: Any            # LabBackends
    settings: Any
    notes: dict = field(default_factory=dict)


class Workflow:
    name = ""
    title = ""
    target_kind = "asset"
    risk_tier = "medium"           # low|medium|high
    pre_approved = False           # low-risk, may auto-execute within lab policy
    reversible = True
    rollback_strategy = "restore_before_state"
    timeout_s = 60
    verify_controls: list[str] = []
    safety_scope = "simulated lab state only"
    impact = ""

    def department(self, ctx: WorkContext, target: str) -> str:
        return ctx.env.asset(target)["department"]

    def prerequisites(self, ctx: WorkContext, target: str, params: dict) -> None:
        pass

    def snapshot(self, ctx: WorkContext, target: str, params: dict) -> dict:
        raise NotImplementedError

    def changes(self, ctx: WorkContext, target: str, params: dict) -> list[dict]:
        raise NotImplementedError

    def apply(self, ctx: WorkContext, target: str, params: dict) -> dict:
        raise NotImplementedError

    def postcondition(self, ctx: WorkContext, target: str, params: dict) -> tuple[bool, str]:
        """Independent re-check: default re-evaluates verify_controls through the policy engine."""
        from ..jobs.context import build_ctx
        from ..policies.engine import evaluate
        res = evaluate(ctx.env.state, build_ctx(ctx.db, ctx.env, ctx.lab), self.verify_controls)
        subj = self.verify_subject(ctx, target, params)
        bad = [r for r in res if r["status"] in ("fail", "unknown") and (subj is None or r["subject"] == subj)]
        return (not bad, "; ".join(f"{r['control_id']}:{r['subject']}={r['status']}" for r in bad) or "controls pass")

    def verify_subject(self, ctx, target, params):
        return ctx.env.asset(target)["name"]

    def rollback(self, ctx: WorkContext, target: str, params: dict, before: dict) -> dict:
        raise NotImplementedError

    def describe(self) -> dict:
        return {"name": self.name, "title": self.title, "target_kind": self.target_kind, "risk_tier": self.risk_tier,
                "pre_approved": self.pre_approved, "reversible": self.reversible, "rollback_strategy": self.rollback_strategy,
                "timeout_s": self.timeout_s, "verify_controls": self.verify_controls, "safety_scope": self.safety_scope,
                "impact": self.impact}
