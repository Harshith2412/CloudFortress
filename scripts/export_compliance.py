#!/usr/bin/env python3
"""Compliance evidence export (CISO Assistant import NOT verified). Maps controls to NIST CSF 2.0 / SP 800-53r5 IDs with
latest status, evidence reference and freshness. IDs only — no proprietary or framework text reproduced. Not a certification."""
from __future__ import annotations

import csv
import json
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lab" / "scenarios"))
from harness import instance  # noqa: E402


def main(out_dir: str) -> int:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td, instance(Path(td)) as (api, _):
        run = api.post("/assessments", "analyst1").json()
        evals = api.get("/evaluations", params={"limit": 1000}).json()["items"]
        cat = {c["id"]: c for c in api.get("/controls").json()["items"]}
    by = defaultdict(Counter)
    for e in evals:
        by[e["control_id"]][e["status"]] += 1
    rows = []
    for cid, c in cat.items():
        st = by[cid]
        overall = "fail" if st["fail"] else "unknown" if st["unknown"] else "exception" if st["exception"] else "pass" if st["pass"] else "not_applicable"
        rows.append({"control_id": cid, "title": c["title"], "nist_csf_2_0": ";".join(c["mappings"]["nist_csf_2_0"]),
                     "nist_800_53_r5": ";".join(c["mappings"]["nist_800_53_r5"]), "overall": overall,
                     **{k: st.get(k, 0) for k in ("pass", "fail", "unknown", "not_applicable", "exception")},
                     "evidence_id": run["evidence"], "assessment_run": run["run_id"], "source_class": "SIMULATED", "evidence_age_days": 0})
    with open(out / "compliance_export.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    csf = defaultdict(Counter)
    for r in rows:
        for fn in r["nist_csf_2_0"].split(";"):
            csf[fn.split(".")[0]][r["overall"]] += 1
    (out / "compliance_export.json").write_text(json.dumps({"disclaimer": "Simulated lab evidence; not an audit or certification.",
                                                            "catalog_sha256": run["catalog_sha256"], "controls": rows,
                                                            "csf_function_rollup": csf}, indent=2))
    print(json.dumps({"controls": len(rows), "by_overall": Counter(r["overall"] for r in rows)}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "evidence/compliance"))
