#!/usr/bin/env python3
"""Run all lab scenarios, each in a fresh instance. Writes JSON + Markdown results. Exit 1 if any scenario fails."""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
import traceback
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from harness import instance  # noqa: E402
from scenarios import S  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="evidence/scenarios")
    ap.add_argument("--only", nargs="*")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    results = []
    for sc in S:
        if a.only and sc["id"] not in a.only:
            continue
        t0 = time.perf_counter()
        with tempfile.TemporaryDirectory() as td, instance(Path(td)) as (api, settings):
            api._settings = settings
            try:
                ok, observed = sc["fn"](api)
                err = None
            except Exception as e:  # a crashing scenario is a failure, never a pass
                ok, observed, err = False, {}, f"{type(e).__name__}: {e}\n{traceback.format_exc(limit=3)}"
            results.append({"id": sc["id"], "title": sc["title"], "expected": sc["expected"], "source_class": sc["source_class"],
                            "outcome": "pass" if ok else "fail", "observed": observed, "error": err,
                            "api_calls": api.log, "seconds": round(time.perf_counter() - t0, 3),
                            "setup": "fresh isolated instance; seeded deterministic enterprise (seed 2026.12.1)",
                            "cleanup": "instance directory deleted after run"})
        print(f"{sc['id']} {results[-1]['outcome'].upper():4} {sc['title']}", flush=True)
    summary = {"total": len(results), "pass": sum(r["outcome"] == "pass" for r in results), "fail": sum(r["outcome"] == "fail" for r in results),
               "skipped": 0}
    (out / "scenario_results.json").write_text(json.dumps({"summary": summary, "results": results}, indent=2, default=str))
    md = ["# Scenario results", "", f"Total {summary['total']}, pass {summary['pass']}, fail {summary['fail']}, skipped 0.", "",
          "| id | title | source class | outcome | seconds |", "|---|---|---|---|---|"]
    md += [f"| {r['id']} | {r['title']} | {r['source_class']} | {r['outcome']} | {r['seconds']} |" for r in results]
    (out / "scenario_results.md").write_text("\n".join(md) + "\n")
    print(json.dumps(summary))
    return 0 if summary["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
