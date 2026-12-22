"""Catalog-driven positive/negative tests: each control passes for its subject on the seed, and fails after its fault."""
import copy
from datetime import datetime, timedelta

import pytest
from app.policies.engine import coverage, evaluate, load_catalog
from app.policies.evaluators import EVALUATORS, Ctx
from app.simulator.faults import FAULTS, apply_fault
from app.simulator.seed import build_seed

CATALOG = load_catalog()["controls"]


def make_ctx(now):
    return Ctx(now=now,
               findings=[{"id": "F-001", "asset_id": "AST-007", "rule_id": "gvm:1", "status": "open", "owner": "u.omar", "severity": "high",
                          "priority": "P2", "sla_due": now + timedelta(days=20), "first_seen": now - timedelta(days=3), "epss": None, "kev": None, "enrichment_source": None,
                          "escalated": False, "verified_by_reassessment": False},
                         {"id": "F-002", "asset_id": "AST-006", "rule_id": "gvm:2", "status": "open", "owner": "u.omar", "severity": "critical",
                          "priority": "P1", "sla_due": now + timedelta(days=5), "epss": 0.2, "kev": False, "enrichment_source": "fixture:epss-2026-11",
                          "escalated": False, "verified_by_reassessment": False},
                         {"id": "F-003", "asset_id": "AST-004", "rule_id": "gvm:3", "status": "closed", "owner": "u.lin", "severity": "medium",
                          "priority": "P3", "sla_due": now, "epss": None, "kev": None, "enrichment_source": None,
                          "escalated": False, "verified_by_reassessment": True}],
               exceptions=[{"id": "EXC-001", "control_id": "END-03", "subject": "eng-ws-02", "owner": "u.lin", "status": "active",
                            "expires_at": now + timedelta(days=30)}],
               evidence=[{"id": "EV-1", "recorded_sha256": "a" * 64, "actual_sha256": "a" * 64, "age_days": 1}],
               evidence_texts=["clean evidence"], audit_chain_ok=True)


def status_for(results, cid, subject):
    rs = [r for r in results if r["control_id"] == cid and r["subject"] == subject]
    assert rs, f"no result for {cid}/{subject}"
    return rs[0]["status"]


@pytest.mark.parametrize("spec", CATALOG, ids=[c["id"] for c in CATALOG])
def test_control_positive(spec):
    s = build_seed()
    now = datetime.fromisoformat(s["clock"]).replace(tzinfo=None)
    res = evaluate(s, make_ctx(now), [spec["id"]])
    assert status_for(res, spec["id"], spec["tests"]["subject"]) == "pass"


@pytest.mark.parametrize("spec", CATALOG, ids=[c["id"] for c in CATALOG])
def test_control_negative(spec):
    s = build_seed()
    now = datetime.fromisoformat(s["clock"]).replace(tzinfo=None)
    ctx = make_ctx(now)
    apply_fault(spec["tests"]["fault"], s, ctx)
    res = evaluate(s, ctx, [spec["id"]])
    assert status_for(res, spec["id"], spec["tests"]["subject"]) == "fail"


def test_catalog_integrity():
    ids = [c["id"] for c in CATALOG]
    assert len(ids) == 60 == len(set(ids))
    for c in CATALOG:
        assert c["id"] in EVALUATORS and c["tests"]["fault"] in FAULTS
        assert c["mappings"]["nist_csf_2_0"] and c["mappings"]["nist_800_53_r5"]
        assert c["required_evidence"] and c["expected"]


def test_unknown_source_never_passes():
    s = build_seed()
    s["sources_available"].update(wazuh=False, suricata=False, greenbone=False)
    s["dlp"]["scanner_available"] = False
    now = datetime.fromisoformat(s["clock"]).replace(tzinfo=None)
    res = evaluate(s, Ctx(now=now), ["END-02", "NET-10", "VUL-01", "SEC-08", "SEC-04", "OPS-03", "IAM-10"])
    assert res and all(r["status"] == "unknown" for r in res)


def test_evaluator_crash_is_unknown(monkeypatch):
    def boom(*a):
        raise RuntimeError("x")
    monkeypatch.setitem(EVALUATORS, "NET-01", boom)
    s = build_seed()
    res = evaluate(s, Ctx(now=datetime(2026, 12, 1)), ["NET-01"])
    assert res[0]["status"] == "unknown"


def test_exception_converts_fail_and_expires():
    s = build_seed()
    now = datetime.fromisoformat(s["clock"]).replace(tzinfo=None)
    next(a for a in s["assets"] if a["name"] == "eng-ws-02")["packages"].pop("auditd")
    ctx = make_ctx(now)
    assert status_for(evaluate(s, ctx, ["END-03"]), "END-03", "eng-ws-02") == "exception"
    ctx.exceptions[0]["expires_at"] = now - timedelta(seconds=1)
    assert status_for(evaluate(s, ctx, ["END-03"]), "END-03", "eng-ws-02") == "fail"


def test_evaluation_is_deterministic():
    s = build_seed()
    now = datetime.fromisoformat(s["clock"]).replace(tzinfo=None)
    assert evaluate(copy.deepcopy(s), make_ctx(now)) == evaluate(copy.deepcopy(s), make_ctx(now))


def test_coverage_formula_excludes_na_includes_unknown():
    c = coverage([{"status": "pass", "control_id": "A"}, {"status": "fail", "control_id": "A"},
                  {"status": "unknown", "control_id": "B"}, {"status": "not_applicable", "control_id": "C"}])
    assert c["denominator"] == 3 and c["pass_ratio"] == round(1 / 3, 4)


def test_vul02_triage_window_and_meta_exclusion():
    s = build_seed()
    now = datetime.fromisoformat(s["clock"]).replace(tzinfo=None)
    ctx = make_ctx(now)
    ctx.findings[0].update(owner=None, first_seen=now)
    ctx.findings.append({**ctx.findings[0], "id": "F-META", "rule_id": "control:VUL-02", "first_seen": now - timedelta(days=9)})
    res = {r["subject"]: r["status"] for r in evaluate(s, ctx, ["VUL-02"])}
    assert res["F-001"] == "not_applicable" and "F-META" not in res
