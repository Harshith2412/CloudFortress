#!/usr/bin/env python3
"""CloudFortress CLI. All operations go through the HTTP API, so server-side RBAC always applies.

  --url http://127.0.0.1:8000   talk to a running server (default when CF_URL is set)
  --local                       run the API in-process (simulation profile) — still authenticated via the API
Credentials: CF_USER / CF_PASSWORD env vars, or --user and an interactive password prompt.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))


class Client:
    def __init__(self, args):
        if args.local or not (args.url or os.environ.get("CF_URL")):
            from app.api.app import create_app
            from fastapi.testclient import TestClient
            self.http = TestClient(create_app())
            self.http.__enter__()
            self.base = "/api/v1"
        else:
            import httpx
            self.http = httpx.Client(base_url=(args.url or os.environ["CF_URL"]).rstrip("/"), timeout=60)
            self.base = "/api/v1"
        user = args.user or os.environ.get("CF_USER")
        pw = os.environ.get("CF_PASSWORD")
        if not user:
            sys.exit("set CF_USER/--user")
        if pw is None:
            pw = getpass.getpass(f"password for {user}: ")
        r = self.http.post(f"{self.base}/auth/login", json={"username": user, "password": pw})
        if r.status_code != 200:
            sys.exit(f"login failed: {r.status_code} {r.text}")
        self.h = {"Authorization": f"Bearer {r.json()['access_token']}"}

    def call(self, method, path, **kw):
        headers = {**self.h, **kw.pop("headers", {})}
        r = self.http.request(method, self.base + path, headers=headers, **kw)
        ctype = r.headers.get("content-type", "")
        body = r.json() if "json" in ctype else r.text
        return r.status_code, body


def out(code, body, as_json=True):
    if isinstance(body, str):
        print(body)
    else:
        print(json.dumps(body, indent=2, default=str))
    return 0 if code < 400 else 1


def main(argv=None):
    ap = argparse.ArgumentParser(prog="cloudfortress", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--url")
    ap.add_argument("--local", action="store_true")
    ap.add_argument("--user")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="platform status")
    s = sub.add_parser("seed", help="seed/reset the simulated enterprise (admin)")
    s.add_argument("--reset", action="store_true")
    s = sub.add_parser("inventory-import", help="import NetBox JSON or GLPI CSV")
    s.add_argument("format", choices=["netbox-json", "glpi-csv"])
    s.add_argument("file")
    sub.add_parser("assess", help="run control assessment")
    s = sub.add_parser("findings", help="list prioritized findings")
    s.add_argument("--status")
    s.add_argument("--priority")
    s = sub.add_parser("import-findings", help="ingest scanner report")
    s.add_argument("format", choices=["nuclei-jsonl", "greenbone-xml", "cloudfortress-v1"])
    s.add_argument("file")
    s = sub.add_parser("preview", help="create remediation plan (dry run)")
    s.add_argument("workflow")
    s.add_argument("target")
    s.add_argument("--param", action="append", default=[], help="key=value")
    s = sub.add_parser("approve", help="approve plan (approver)")
    s.add_argument("plan_id")
    s.add_argument("--reject", action="store_true")
    s = sub.add_parser("execute", help="execute approved plan (operator)")
    s.add_argument("plan_id")
    s.add_argument("--idempotency-key", default=None)
    s = sub.add_parser("verify", help="independently re-verify a finding")
    s.add_argument("finding_id")
    s = sub.add_parser("job", help="show job steps/rollback")
    s.add_argument("job_id")
    s = sub.add_parser("fault", help="inject a lab fault (admin, simulation only)")
    s.add_argument("name")
    s = sub.add_parser("report", help="summary report")
    s.add_argument("--format", choices=["json", "csv", "md"], default="md")
    sub.add_parser("export-evidence", help="list evidence records with hashes")
    sub.add_parser("workflows", help="list workflows")
    sub.add_parser("audit-verify", help="verify audit hash chain")
    a = ap.parse_args(argv)
    c = Client(a)
    if a.cmd == "status":
        return out(*c.call("GET", "/status"))
    if a.cmd == "seed":
        return out(*c.call("POST", "/lab/seed", params={"reset": a.reset}))
    if a.cmd == "inventory-import":
        return out(*c.call("POST", "/inventory/import", json={"format": a.format, "content": Path(a.file).read_text()}))
    if a.cmd == "assess":
        return out(*c.call("POST", "/assessments"))
    if a.cmd == "findings":
        code, body = c.call("GET", "/findings", params={k: v for k, v in (("status", a.status), ("priority", a.priority)) if v})
        if code >= 400:
            return out(code, body)
        for f in body["items"]:
            r = f["risk"] or {}
            print(f"{f['id']:16} {r.get('priority', '-'):3} {r.get('score', '-'):>5} {f['status']:15} {f['subject'][:22]:22} {f['title'][:60]}")
        return 0
    if a.cmd == "import-findings":
        return out(*c.call("POST", "/findings/import", json={"format": a.format, "content": Path(a.file).read_text()}))
    if a.cmd == "preview":
        params = dict(p.split("=", 1) for p in a.param)
        return out(*c.call("POST", "/plans", json={"workflow": a.workflow, "target": a.target, "params": params}))
    if a.cmd == "approve":
        code, plan = c.call("GET", f"/plans/{a.plan_id}")
        if code >= 400:
            return out(code, plan)
        return out(*c.call("POST", f"/plans/{a.plan_id}/approvals", json={"plan_version": plan["plan_version"], "plan_hash": plan["plan_hash"],
                                                                          "decision": "reject" if a.reject else "approve"}))
    if a.cmd == "execute":
        return out(*c.call("POST", f"/plans/{a.plan_id}/execute", headers={"Idempotency-Key": a.idempotency_key or uuid.uuid4().hex}))
    if a.cmd == "verify":
        return out(*c.call("POST", f"/findings/{a.finding_id}/verify"))
    if a.cmd == "job":
        return out(*c.call("GET", f"/jobs/{a.job_id}"))
    if a.cmd == "fault":
        return out(*c.call("POST", "/lab/faults", json={"fault": a.name}))
    if a.cmd == "report":
        return out(*c.call("GET", "/reports/summary", params={"fmt": a.format}))
    if a.cmd == "export-evidence":
        return out(*c.call("GET", "/evidence", params={"limit": 1000}))
    if a.cmd == "workflows":
        return out(*c.call("GET", "/workflows"))
    if a.cmd == "audit-verify":
        return out(*c.call("GET", "/audit/verify"))
    return 2


if __name__ == "__main__":
    sys.exit(main())
