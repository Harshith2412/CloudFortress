#!/usr/bin/env python3
"""Generate reference docs from source-of-truth code/data so they cannot drift."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from app.policies.engine import load_catalog  # noqa: E402
from app.risk.model import SLA_DAYS, THRESHOLDS  # noqa: E402
from app.services import RUNBOOK_FOR  # noqa: E402
from app.simulator.seed import ZONE_POLICY, build_seed  # noqa: E402
from app.workflows.catalog import WORKFLOWS  # noqa: E402


def main():
    cat = load_catalog()
    md = [f"# Control catalog (v{cat['catalog_version']})", "", f"Generated from `security/controls/catalog.yaml` (sha256 `{cat['catalog_sha256'][:16]}…`).",
          "Framework columns list **identifiers only** (NIST CSF 2.0 subcategories, SP 800-53 Rev. 5 controls) as a mapping aid; no framework text is",
          "reproduced and no compliance certification is implied.", "",
          "| ID | Control | Target | Severity | Evidence | Expected | Remediation workflow | CSF 2.0 | 800-53r5 | Tests (subject / fault) |", "|---|---|---|---|---|---|---|---|---|---|"]
    for c in cat["controls"]:
        md.append(f"| {c['id']} | {c['title']} | {c['target']}{' ('+', '.join(c['applies_to'])+')' if c['applies_to'] else ''} | {c['severity']} | "
                  f"{c['required_evidence']} | {c['expected']} | {c['remediation_workflow'] or '—'} | {', '.join(c['mappings']['nist_csf_2_0'])} | "
                  f"{', '.join(c['mappings']['nist_800_53_r5'])} | `{c['tests']['subject']}` / `{c['tests']['fault']}` |")
    md += ["", "Evaluator implementations: `backend/app/policies/evaluators.py`. Positive/negative tests: `backend/tests/test_controls.py`.",
           "Statuses: pass, fail, unknown (source unavailable or observation missing — never counted as pass), not_applicable, exception (active, scoped, unexpired)."]
    (ROOT / "security/controls/CONTROL_CATALOG.md").write_text("\n".join(md) + "\n")

    wmd = ["# Remediation workflows (18)", "", "Generated from `backend/app/workflows/catalog.py`. Every workflow: prerequisites → dry-run changes → approval "
           "(unless pre-approved low-risk in the simulation profile) → revalidate plan hash → snapshot → apply (≤3 attempts on transient errors) → "
           "independent postcondition (policy engine re-check) → success, or rollback + re-check, or escalation (`needs_attention` + incident).", "",
           "| workflow | title | target | risk | pre-approved | reversible | rollback / compensation | verified by | safety scope |", "|---|---|---|---|---|---|---|---|---|"]
    for w in WORKFLOWS.values():
        d = w.describe()
        wmd.append(f"| `{d['name']}` | {d['title']} | {d['target_kind']} | {d['risk_tier']} | {d['pre_approved']} | {d['reversible']} | {d['rollback_strategy']} | "
                   f"{', '.join(d['verify_controls']) or 'workflow-specific check'} | {d['safety_scope']} |")
    wmd += ["", "Timeout: 60 s per workflow apply step. Irreversible workflows (credential revocation, expired-peer removal) never 'resurrect' access; "
            "on verification failure they escalate."]
    (ROOT / "docs/operations/workflows.md").write_text("\n".join(wmd) + "\n")

    s = build_seed()
    (ROOT / "lab/seed/enterprise.json").write_text(json.dumps(s, indent=1))
    (ROOT / "lab/topology/topology.yaml").write_text(yaml.safe_dump({"zones": s["network"]["zones"], "zone_cidrs": {
        "user": "10.10.0.0/16", "app": "10.20.0.0/16", "db": "10.30.0.0/16", "vpn": "10.40.0.0/24", "mgmt": "10.50.0.0/16",
        "assess": "10.60.0.0/16", "dmz": "10.70.0.0/16"}, "assets": [{k: a[k] for k in ("id", "name", "zone", "ip", "runtime_class")} for a in s["assets"]]}, sort_keys=False))
    (ROOT / "security/policies/zone-policy.yaml").write_text("# Default deny; first match wins. Source of truth: backend/app/simulator/seed.py ZONE_POLICY\n"
                                                             + yaml.safe_dump({"rules": ZONE_POLICY}, sort_keys=False))
    (ROOT / "security/policies/risk-policy.yaml").write_text(yaml.safe_dump({"policy_version": "RISK-1.0", "thresholds": dict(THRESHOLDS), "sla_days": SLA_DAYS,
        "exceptions": {"max_days": 90, "requires": ["exact subject", "owner", "justification", "approver != requester"]},
        "triage_window_days": 1}, sort_keys=False))
    (ROOT / "security/detections/detections.yaml").write_text(yaml.safe_dump({"rules": [
        {"event_type": k, "min_severity": "high", "runbook": v, "dedup_window_minutes": 15, "action": "open incident (one per runbook+asset while open)"}
        for k, v in RUNBOOK_FOR.items()]}, sort_keys=False))
    rb = ["# Runbook index", "", "| id | title | trigger events | default severity | containment workflows |", "|---|---|---|---|---|"]
    for f in sorted((ROOT / "security/runbooks").glob("*.yaml")):
        r = yaml.safe_load(f.read_text())
        rb.append(f"| [{r['id']}]({r['id']}.md) | {r['title']} | {', '.join(r['trigger_events'])} | {r['default_severity']} | {', '.join(r['containment_workflows'])} |")
    (ROOT / "security/runbooks/README.md").write_text("\n".join(rb) + "\n")
    print("generated docs")


if __name__ == "__main__":
    main()
