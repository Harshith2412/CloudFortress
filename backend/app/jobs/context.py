from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import select

from ..evidence.audit import verify_chain
from ..integrations.local_lab import LocalBackup, LocalPKI, LocalSecretStore
from ..models import Evidence, Finding, PolicyException, RiskAssessment
from ..policies.evaluators import Ctx


@dataclass
class LabBackends:
    root: Path
    pki: LocalPKI
    secrets: LocalSecretStore
    backup: LocalBackup
    evidence_root: Path

    @classmethod
    def at(cls, root: str | Path, evidence_root: str | Path) -> LabBackends:
        r = Path(root).resolve()
        r.mkdir(parents=True, exist_ok=True)
        return cls(r, LocalPKI(r), LocalSecretStore(r), LocalBackup(r), Path(evidence_root).resolve())


def finding_dict(db, f: Finding) -> dict:
    ra = db.execute(select(RiskAssessment).where(RiskAssessment.finding_id == f.id)
                    .order_by(RiskAssessment.id.desc()).limit(1)).scalar_one_or_none()
    return {"id": f.id, "asset_id": f.asset_id or f.subject, "rule_id": f.rule_id, "status": f.status, "owner": f.owner,
            "severity": f.severity, "priority": ra.priority if ra else None, "first_seen": f.first_seen, "sla_due": f.sla_due, "epss": f.epss, "kev": f.kev,
            "enrichment_source": f.enrichment_source,
            "escalated": any(h.get("escalated") for h in f.history),
            "verified_by_reassessment": any(h.get("verified_by_reassessment") for h in f.history)}


def build_ctx(db, env, lab: LabBackends | None, scan_evidence: bool = True) -> Ctx:
    now = env.now.replace(tzinfo=None)
    findings = [finding_dict(db, f) for f in db.execute(select(Finding)).scalars()]
    exceptions = [{"id": e.id, "control_id": e.control_id, "subject": e.subject, "owner": e.owner, "status": e.status,
                   "expires_at": e.expires_at} for e in db.execute(select(PolicyException)).scalars()]
    ev_rows = list(db.execute(select(Evidence).order_by(Evidence.created_at.desc()).limit(500)).scalars())
    evidence, texts = None, None
    if lab is not None and scan_evidence:
        from ..evidence.store import EvidenceStore, sha256_bytes
        store = EvidenceStore(lab.evidence_root)
        evidence, texts = [], []
        for e in ev_rows:
            p = store.root / e.path
            body = p.read_bytes() if p.exists() else b""
            evidence.append({"id": e.id, "recorded_sha256": e.sha256, "actual_sha256": sha256_bytes(body) if body else "missing",
                             "age_days": max(0, (now - e.created_at).days)})
            texts.append(body.decode(errors="replace"))
        evidence = evidence or None
    return Ctx(now=now, findings=findings, exceptions=exceptions, evidence=evidence, evidence_texts=texts,
               secret_values=lab.secrets.all_values() if lab else [], audit_chain_ok=verify_chain(db)["ok"])
