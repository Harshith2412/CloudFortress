"""Policy engine: loads the versioned YAML catalog, evaluates deterministically, applies scoped exceptions."""
from __future__ import annotations

import hashlib
from collections import Counter
from functools import lru_cache
from pathlib import Path

import yaml

from .evaluators import EVALUATORS, Ctx, Result

CATALOG_PATH = Path(__file__).resolve().parents[3] / "security" / "controls" / "catalog.yaml"
STATUSES = ("pass", "fail", "unknown", "not_applicable", "exception")


@lru_cache
def load_catalog(path: str | None = None) -> dict:
    p = Path(path) if path else CATALOG_PATH
    raw = p.read_bytes()
    data = yaml.safe_load(raw)
    ids = [c["id"] for c in data["controls"]]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate control id in catalog")
    for c in data["controls"]:
        if c["id"] not in EVALUATORS:
            raise ValueError(f"control {c['id']} has no evaluator")
        if c["severity"] not in ("low", "medium", "high", "critical"):
            raise ValueError(f"control {c['id']} invalid severity")
    data["catalog_sha256"] = hashlib.sha256(raw).hexdigest()
    return data


def evaluate(state: dict, ctx: Ctx, control_ids: list[str] | None = None) -> list[dict]:
    catalog = load_catalog()
    results = []
    for spec in catalog["controls"]:
        if control_ids and spec["id"] not in control_ids:
            continue
        try:
            rs = EVALUATORS[spec["id"]](state, ctx, spec)
        except Exception as exc:  # evaluator failure must never be reported as pass
            rs = [Result("environment", "unknown", f"evaluator error: {type(exc).__name__}")]
        if not rs:
            rs = [Result("environment", "not_applicable", "no applicable subjects")]
        for r in rs:
            status, reason = r.status, r.reason
            if status == "fail":
                exc = _matching_exception(ctx, spec["id"], r.subject)
                if exc:
                    status, reason = "exception", f"{reason} [excepted by {exc['id']} until {exc['expires_at'].date()}]"
            results.append({"control_id": spec["id"], "control_version": spec["version"], "subject": r.subject,
                            "status": status, "reason": reason, "severity": spec["severity"], "observed": r.observed})
    return results


def _matching_exception(ctx: Ctx, cid: str, subject: str):
    for e in ctx.exceptions:
        if e["status"] == "active" and e["control_id"] == cid and e["subject"] == subject and e["expires_at"] > ctx.now:
            return e
    return None


def coverage(results: list[dict]) -> dict:
    """Coverage = pass / (pass + fail + unknown + exception). not_applicable excluded from denominator.
    Unknown is counted in the denominator so missing data lowers coverage instead of inflating it."""
    c = Counter(r["status"] for r in results)
    denom = c["pass"] + c["fail"] + c["unknown"] + c["exception"]
    return {"counts": {s: c.get(s, 0) for s in STATUSES}, "evaluations": len(results), "denominator": denom,
            "formula": "pass / (pass + fail + unknown + exception)",
            "pass_ratio": round(c["pass"] / denom, 4) if denom else None,
            "controls_evaluated": len({r["control_id"] for r in results})}
