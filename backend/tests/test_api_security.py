import pytest

ENDPOINTS = [("GET", "/assets"), ("GET", "/findings"), ("POST", "/assessments"), ("GET", "/audit"), ("POST", "/plans"),
             ("GET", "/status"), ("POST", "/lab/faults"), ("GET", "/metrics")]


@pytest.mark.parametrize("method,path", ENDPOINTS)
def test_unauthenticated_rejected(api, method, path):
    assert api.req(method, path, user=None).status_code == 401


def test_garbage_and_malformed_tokens_rejected(api):
    for h in ("Bearer abc.def.ghi", "Basic Zm9vOmJhcg==", "Bearer " + "a" * 9000):
        assert api.c.get("/api/v1/assets", headers={"Authorization": h}).status_code == 401


def test_cross_department_object_access_denied(api):
    assert api.get("/assets/AST-001", "analyst-fin").status_code == 404
    assert api.get("/assets/AST-007", "analyst-fin").status_code == 200
    depts = {a["department"] for a in api.get("/assets", "analyst-fin").json()["items"]}
    assert depts == {"Finance"}


def test_operator_scope_enforced_on_plans(api):
    api.fault("outdated_openssl")
    r = api.plan("remediate-outdated-package", "fin-db-01", user="operator-eng")
    assert r.status_code == 403


def test_role_matrix(api):
    assert api.post("/assessments", "auditor1").status_code == 403
    assert api.plan("restore-app-config", "hr-portal", user="analyst1").status_code == 403
    assert api.get("/audit", "analyst1").status_code == 403
    assert api.get("/audit", "auditor1").status_code == 200
    assert api.get("/assets", "svc-collector").status_code == 403
    assert api.post("/events", "svc-collector", json=[]).status_code == 200


def test_lab_admin_routes_require_admin(api):
    for u in ("analyst1", "operator1", "approver1"):
        assert api.post("/lab/faults", u, json={"fault": "sensor_stale"}).status_code == 403
        assert api.post("/lab/seed", u).status_code == 403


def test_approver_cannot_execute(api):
    api.fault("config_drift")
    p = api.plan("restore-app-config", "hr-portal").json()
    api.approve(p)
    assert api.execute(p["id"], user="approver1").status_code == 403


@pytest.mark.parametrize("body", [{"workflow": "restore-app-config", "target": "../../etc/passwd"},
                                  {"workflow": "restore-app-config", "target": "a b"},
                                  {"workflow": "x" * 100, "target": "hr-portal"}, {"target": "hr-portal"}])
def test_invalid_plan_input_rejected(api, body):
    assert api.post("/plans", "operator1", json=body).status_code == 422


def test_pagination_bounds_validated(api):
    assert api.get("/assets", params={"limit": 100000}).status_code == 422
    r = api.get("/assets", params={"limit": 5, "offset": 20}).json()
    assert r["total"] == 22 and len(r["items"]) == 2


def test_security_headers_and_no_stack_traces(api):
    r = api.get("/assets/nope")
    assert r.status_code == 404
    for h in ("X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy", "X-Correlation-ID"):
        assert h in r.headers
    assert "Traceback" not in r.text


def test_cors_restrictive(api):
    r = api.c.options("/api/v1/assets", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"})
    assert r.headers.get("access-control-allow-origin") != "https://evil.example"


def test_login_rate_limited(settings):
    from app.api.app import create_app
    from fastapi.testclient import TestClient
    with TestClient(create_app(settings)) as c:
        codes = [c.post("/api/v1/auth/login", json={"username": "admin1", "password": "wrong"}).status_code for _ in range(12)]
    assert codes[:10] == [401] * 10 and 429 in codes[10:]


def test_oidc_profile_fails_closed(tmp_path):
    from app.api.app import create_app
    from app.config import Settings
    from fastapi.testclient import TestClient
    s = Settings(profile="local-core", auth_mode="oidc", oidc_issuer="https://idp.lab.internal/realms/cf",
                 oidc_jwks_url="http://127.0.0.1:9/jwks", database_url=f"sqlite:///{tmp_path}/x.db",
                 lab_runtime_dir=str(tmp_path / "lab"), evidence_dir=str(tmp_path / "ev"))
    with TestClient(create_app(s)) as c:
        assert c.post("/api/v1/auth/login", json={"username": "admin1", "password": "x"}).status_code == 404
        assert c.get("/api/v1/assets", headers={"Authorization": "Bearer a.b.c"}).status_code == 401


def test_metrics_restricted_and_real(api):
    assert api.get("/metrics", "analyst1").status_code == 403
    api.get("/assets")
    t = api.get("/metrics").text
    assert 'cloudfortress_http_requests_total{route="/api/v1/assets",status="200"}' in t and "cloudfortress_assets_total 22" in t


def test_out_of_scope_target_rejected(api):
    assert api.post("/targets/validate", json={"target": "https://198.51.100.7"}).status_code == 422
    assert api.post("/targets/validate", json={"target": "hr-portal.lab.internal"}).json()["in_scope"] is True


def test_unsafe_report_import_rejected(api):
    r = api.post("/findings/import", "analyst1", json={"format": "greenbone-xml",
                                                       "content": '<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><report/>'})
    assert r.status_code == 422
