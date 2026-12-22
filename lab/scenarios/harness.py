"""Shared in-process harness: builds an isolated CloudFortress instance (fresh DB, lab runtime, evidence dir)."""
from __future__ import annotations

import sys
import uuid
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.auth.core import bootstrap_operators  # noqa: E402
from app.config import Settings  # noqa: E402

PASSWORDS = {n: f"lab-pw-{n}-{uuid.uuid4().hex[:6]}" for n in ("admin1", "analyst1", "analyst-fin", "operator1", "operator-eng",
                                                                "approver1", "approver2", "auditor1", "svc-collector")}


class Api:
    def __init__(self, client, passwords):
        self.c, self.pw, self.tokens, self.log = client, passwords, {}, []

    def tok(self, user):
        if user not in self.tokens:
            r = self.c.post("/api/v1/auth/login", json={"username": user, "password": self.pw[user]})
            assert r.status_code == 200, r.text
            self.tokens[user] = r.json()["access_token"]
        return self.tokens[user]

    def req(self, method, path, user="admin1", **kw):
        headers = kw.pop("headers", {})
        if user:
            headers["Authorization"] = f"Bearer {self.tok(user)}"
        r = self.c.request(method, "/api/v1" + path, headers=headers, **kw)
        self.log.append({"actor": user, "call": f"{method} /api/v1{path}", "status": r.status_code})
        return r

    def get(self, path, user="admin1", **kw):
        return self.req("GET", path, user, **kw)

    def post(self, path, user="admin1", **kw):
        return self.req("POST", path, user, **kw)

    def put(self, path, user="admin1", **kw):
        return self.req("PUT", path, user, **kw)

    def fault(self, name):
        r = self.post("/lab/faults", json={"fault": name})
        assert r.status_code == 200, r.text

    def plan(self, workflow, target, params=None, user="operator1", **kw):
        return self.post("/plans", user, json={"workflow": workflow, "target": target, "params": params or {}, **kw})

    def approve(self, plan, user="approver1"):
        return self.post(f"/plans/{plan['id']}/approvals", user, json={"plan_version": plan["plan_version"], "plan_hash": plan["plan_hash"]})

    def execute(self, plan_id, key=None, user="operator1"):
        return self.post(f"/plans/{plan_id}/execute", user, headers={"Idempotency-Key": key or uuid.uuid4().hex})

    def run_workflow(self, workflow, target, params=None):
        p = self.plan(workflow, target, params).json()
        self.approve(p)
        return self.get(f"/jobs/{self.execute(p['id']).json()['id']}").json()


def make_settings(base: Path, passwords=PASSWORDS, **over) -> Settings:
    lab = base / "lab"
    lab.mkdir(parents=True, exist_ok=True)
    bootstrap_operators(lab / ".operators.json", passwords)
    kw = dict(profile="simulation", auth_mode="sim", database_url=f"sqlite:///{base}/cloudfortress.db", sim_signing_key=uuid.uuid4().hex * 2,
              lab_runtime_dir=str(lab), evidence_dir=str(base / "evidence"), rate_limit_per_minute=100000)
    kw.update(over)
    return Settings(**kw)


@contextmanager
def instance(base: Path, seed: bool = True):
    from app.api.app import create_app
    from fastapi.testclient import TestClient
    s = make_settings(base)
    with TestClient(create_app(s)) as c:
        api = Api(c, PASSWORDS)
        if seed:
            assert api.post("/lab/seed", params={"reset": True}).status_code == 200
        yield api, s
