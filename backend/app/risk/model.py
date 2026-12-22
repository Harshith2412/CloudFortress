"""Risk prioritization model, policy version RISK-1.0.

score = min(10, base * criticality_factor * exposure_factor + exploit_bonus)
  base               = CVSS base score if supplied by a source; else severity proxy (critical 9.5, high 7.5, medium 5.0, low 2.5, info 0)
  criticality_factor = 0.6 + 0.1 * asset_criticality (1..5)  -> 0.7 .. 1.1
  exposure_factor    = 1.2 for internet/VPN-facing zones (dmz, vpn); 1.0 internal; 0.8 isolated assessment zone
  exploit_bonus      = 2.0 if KEV is true; else 2.0 * EPSS if EPSS known; unknown values contribute 0 and lower confidence
priority: P1 >= 9.0, P2 >= 7.0, P3 >= 4.0, else P4.  SLA days: P1 7, P2 30, P3 90, P4 180.
Tie-break (sort order): score desc, KEV true first, criticality desc, first_seen asc, id asc.
Synthetic/fixture EPSS/KEV values are labelled by their source and never treated as authoritative.
"""
from __future__ import annotations

from datetime import datetime, timedelta

POLICY_VERSION = "RISK-1.0"
SEVERITY_BASE = {"critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.5, "info": 0.0}
EXPOSURE = {"dmz": 1.2, "vpn": 1.2, "assess": 0.8}
THRESHOLDS = [("P1", 9.0), ("P2", 7.0), ("P3", 4.0), ("P4", 0.0)]
SLA_DAYS = {"P1": 7, "P2": 30, "P3": 90, "P4": 180}


def score(severity: str, criticality: int, zone: str, cvss: float | None = None,
          epss: float | None = None, kev: bool | None = None) -> dict:
    if severity not in SEVERITY_BASE:
        raise ValueError(f"unknown severity {severity}")
    if not 1 <= criticality <= 5:
        raise ValueError("criticality must be 1..5")
    if cvss is not None and not 0.0 <= cvss <= 10.0:
        raise ValueError("cvss out of range")
    if epss is not None and not 0.0 <= epss <= 1.0:
        raise ValueError("epss out of range")
    base = cvss if cvss is not None else SEVERITY_BASE[severity]
    crit_f = round(0.6 + 0.1 * criticality, 2)
    exp_f = EXPOSURE.get(zone, 1.0)
    if kev:
        bonus, exploit_basis = 2.0, "kev"
    elif epss is not None:
        bonus, exploit_basis = round(2.0 * epss, 4), "epss"
    else:
        bonus, exploit_basis = 0.0, "unknown"
    raw = base * crit_f * exp_f + bonus
    s = round(min(10.0, raw), 2)
    prio = next(p for p, t in THRESHOLDS if s >= t)
    unknown = [k for k, v in (("cvss", cvss), ("epss", epss), ("kev", kev)) if v is None]
    return {"score": s, "priority": prio, "policy_version": POLICY_VERSION,
            "components": {"base": base, "base_source": "cvss" if cvss is not None else "severity_proxy",
                           "criticality_factor": crit_f, "exposure_factor": exp_f, "exploit_bonus": bonus,
                           "exploit_basis": exploit_basis, "raw": round(raw, 4), "unknown_inputs": unknown,
                           "confidence": "full" if not unknown else "partial"}}


def sla_due(priority: str, first_seen: datetime) -> datetime:
    return first_seen + timedelta(days=SLA_DAYS[priority])


def sort_key(item: dict):
    return (-item["score"], 0 if item.get("kev") else 1, -item.get("criticality", 0), item.get("first_seen", ""), item["id"])
