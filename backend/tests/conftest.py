import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.auth.core import bootstrap_operators  # noqa: E402
from app.config import Settings  # noqa: E402

PASSWORDS = {n: f"test-pw-{n}-long" for n in ("admin1", "analyst1", "analyst-fin", "operator1", "operator-eng",
                                              "approver1", "approver2", "auditor1", "svc-collector")}


@pytest.fixture
def settings(tmp_path):
    lab = tmp_path / "lab"
    lab.mkdir()
    bootstrap_operators(lab / ".operators.json", PASSWORDS)
    return Settings(profile="simulation", auth_mode="sim", database_url=f"sqlite:///{tmp_path}/cf.db",
                    sim_signing_key="k" * 48, lab_runtime_dir=str(lab), evidence_dir=str(tmp_path / "evidence"),
                    rate_limit_per_minute=100000)


class Api:
    def __init__(self, client):
        self.c = client
        self.tokens = {}

    def tok(self, user):
        if user not in self.tokens:
            r = self.c.post("/api/v1/auth/login", json={"username": user, "password": PASSWORDS[user]})
            assert r.status_code == 200, r.text
            self.tokens[user] = r.json()["access_token"]
        return self.tokens[user]

    def req(self, method, path, user="admin1", **kw):
        headers = kw.pop("headers", {})
        if user:
            headers["Authorization"] = f"Bearer {self.tok(user)}"
        return self.c.request(method, "/api/v1" + path, headers=headers, **kw)

    def get(self, path, user="admin1", **kw):
        return self.req("GET", path, user, **kw)

    def post(self, path, user="admin1", **kw):
        return self.req("POST", path, user, **kw)

    def put(self, path, user="admin1", **kw):
        return self.req("PUT", path, user, **kw)

    # helpers
    def fault(self, name):
        r = self.post("/lab/faults", json={"fault": name})
        assert r.status_code == 200, r.text

    def plan(self, workflow, target, params=None, user="operator1", **kw):
        return self.post("/plans", user, json={"workflow": workflow, "target": target, "params": params or {}, **kw})

    def approve(self, plan, user="approver1"):
        return self.post(f"/plans/{plan['id']}/approvals", user, json={"plan_version": plan["plan_version"], "plan_hash": plan["plan_hash"]})

    def execute(self, plan_id, key=None, user="operator1"):
        import uuid
        return self.post(f"/plans/{plan_id}/execute", user, headers={"Idempotency-Key": key or uuid.uuid4().hex})

    def run_workflow(self, workflow, target, params=None):
        r = self.plan(workflow, target, params)
        assert r.status_code == 200, r.text
        p = r.json()
        a = self.approve(p)
        assert a.status_code == 200, a.text
        j = self.execute(p["id"])
        assert j.status_code == 201, j.text
        return self.get(f"/jobs/{j.json()['id']}").json()


@pytest.fixture
def api(settings):
    from app.api.app import create_app
    from fastapi.testclient import TestClient
    app = create_app(settings)
    with TestClient(app) as c:
        a = Api(c)
        r = a.post("/lab/seed", params={"reset": True})
        assert r.status_code == 200, r.text
        yield a
