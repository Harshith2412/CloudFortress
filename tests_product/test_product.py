import pytest
from fastapi.testclient import TestClient

from product_security.app import create_app, initialize


@pytest.fixture
def lab(tmp_path):
    path = tmp_path / "db.sqlite"
    tokens = initialize(path)
    client = TestClient(create_app(path))
    def headers(user):
        return {"Authorization": "Bearer " + tokens[user]}
    return client, headers


def call(lab, method, path, user="acme-employee", **kw):
    client, headers = lab
    return client.request(method, "/api/v1/" + path, headers=headers(user), **kw)


@pytest.fixture
def records(lab):
    project = call(lab, "POST", "projects", json={"title": "Lab project"}).json()["id"]
    request = call(lab, "POST", "requests", json={"title": "Change", "project": project}).json()["id"]
    document = call(lab, "POST", "documents", json={"request": request, "name": "note.txt", "content": "private"}).json()["id"]
    return project, request, document


@pytest.mark.parametrize("method,path,idx,body", [
    ("GET", "projects/{}", 0, None), ("PATCH", "projects/{}", 0, {"title": "wrong"}),
    ("GET", "requests/{}", 1, None), ("POST", "requests/{}/submit", 1, None),
    ("GET", "documents/{}", 2, None), ("DELETE", "documents/{}", 2, None),
])
def test_cross_tenant_resource(lab, records, method, path, idx, body):
    assert call(lab, method, path.format(records[idx]), "northwind-employee", json=body).status_code == 404


@pytest.mark.parametrize("path", ["projects", "requests", "documents", "audit"])
def test_cross_tenant_list(lab, records, path):
    assert call(lab, "GET", path, "northwind-admin").json() == []


def test_cross_tenant_project_reference(lab, records):
    assert call(lab, "POST", "requests", "northwind-employee", json={"title": "x", "project": records[0]}).status_code == 404


def test_cross_tenant_document_reference(lab, records):
    assert call(lab, "POST", "documents", "northwind-employee", json={"request": records[1], "name": "a", "content": "a"}).status_code == 404


@pytest.mark.parametrize("decision", ["approve", "reject"])
def test_approval_workflow(lab, records, decision):
    key = records[1]
    assert call(lab, "POST", f"requests/{key}/{decision}", "acme-approver").status_code == 409
    assert call(lab, "POST", f"requests/{key}/submit").status_code == 200
    assert call(lab, "POST", f"requests/{key}/{decision}").status_code == 403
    assert call(lab, "POST", f"requests/{key}/{decision}", "northwind-approver").status_code == 404
    assert call(lab, "POST", f"requests/{key}/{decision}", "acme-approver").status_code == 200
    assert call(lab, "POST", f"requests/{key}/{decision}", "acme-approver").status_code == 409


@pytest.mark.parametrize("token", ["", "Bearer invalid", "Basic x", "Bearer " + "x"*300])
def test_invalid_auth(lab, token):
    assert lab[0].get("/api/v1/projects", headers={"Authorization": token}).status_code == 401


def test_membership_revokes_access(lab):
    assert call(lab, "PATCH", "members/acme-employee", "northwind-admin", json={"active": False}).status_code == 404
    assert call(lab, "PATCH", "members/acme-employee", "acme-employee", json={"active": False}).status_code == 403
    assert call(lab, "PATCH", "members/acme-employee", "acme-admin", json={"active": False}).status_code == 200
    assert call(lab, "GET", "projects").status_code == 401


@pytest.mark.parametrize("body", [{"title": "x", "tenant": "northwind"}, {"title": ""}, {"title": "x"*201}])
def test_input_validation(lab, body):
    assert call(lab, "POST", "projects", json=body).status_code == 422


@pytest.mark.parametrize("name", ["../escape", "..", "a/b", "x\\y"])
def test_unsafe_name(lab, records, name):
    assert call(lab, "POST", "documents", json={"request": records[1], "name": name, "content": "x"}).status_code == 422


def test_audit_scope_and_redaction(lab, records):
    assert call(lab, "GET", "audit").status_code == 403
    events = call(lab, "GET", "audit", "acme-auditor").json()
    assert len(events) == 3 and all(x["tenant"] == "acme" for x in events)
    assert "private" not in str(events)


def test_headers_and_tenant_header(lab):
    client, headers = lab
    result = client.get("/api/v1/tenant", headers={**headers("acme-employee"), "X-Tenant": "northwind"})
    assert result.json()["tenant"] == "acme"
    assert result.headers["cache-control"] == "no-store"


def test_document_content(lab, records):
    assert "content" not in call(lab, "GET", "documents").json()[0]
    assert call(lab, "GET", "documents/" + records[2]).json()["content"] == "private"


def test_request_edit_and_close(lab, records):
    key = records[1]
    assert call(lab, "PATCH", f"requests/{key}", "northwind-employee", json={"title": "x"}).status_code == 404
    assert call(lab, "PATCH", f"requests/{key}", json={"title": "updated"}).json()["title"] == "updated"
    assert call(lab, "POST", f"requests/{key}/close").status_code == 409
    assert call(lab, "POST", f"requests/{key}/submit").status_code == 200
    assert call(lab, "PATCH", f"requests/{key}", json={"title": "late"}).status_code == 409
    assert call(lab, "POST", f"requests/{key}/approve", "acme-approver").status_code == 200
    assert call(lab, "POST", f"requests/{key}/close").json()["state"] == "closed"


def test_document_metadata(lab, records):
    assert "content" not in call(lab, "GET", f"documents/{records[2]}/metadata").json()
    assert call(lab, "GET", f"documents/{records[2]}/metadata", "northwind-employee").status_code == 404
