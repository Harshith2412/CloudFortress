"""Tenant-scoped service desk API. Local lab only; tokens are issued out of band."""
from __future__ import annotations

import hashlib
import secrets
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS tenants(id TEXT PRIMARY KEY, name TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS memberships(
 tenant TEXT NOT NULL REFERENCES tenants(id), user TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('admin','employee','approver','auditor')),
 token_hash TEXT UNIQUE NOT NULL, active INTEGER DEFAULT 1,
 PRIMARY KEY(tenant,user));
CREATE TABLE IF NOT EXISTS projects(
 tenant TEXT NOT NULL REFERENCES tenants(id), id TEXT NOT NULL, title TEXT NOT NULL,
 owner TEXT NOT NULL, PRIMARY KEY(tenant,id));
CREATE TABLE IF NOT EXISTS requests(
 tenant TEXT NOT NULL, id TEXT NOT NULL, project TEXT NOT NULL,
 owner TEXT NOT NULL, title TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'draft',
 PRIMARY KEY(tenant,id), FOREIGN KEY(tenant,project) REFERENCES projects(tenant,id));
CREATE TABLE IF NOT EXISTS documents(
 tenant TEXT NOT NULL, id TEXT NOT NULL, request TEXT NOT NULL,
 owner TEXT NOT NULL, name TEXT NOT NULL, content TEXT NOT NULL,
 PRIMARY KEY(tenant,id), FOREIGN KEY(tenant,request) REFERENCES requests(tenant,id));
CREATE TABLE IF NOT EXISTS events(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT NOT NULL, actor TEXT NOT NULL,
 action TEXT NOT NULL, object_id TEXT NOT NULL, occurred_at TEXT DEFAULT CURRENT_TIMESTAMP);
"""


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Title(Input):
    title: str = Field(min_length=1, max_length=200)


class RequestCreate(Title):
    project: str = Field(min_length=1, max_length=64)


class DocumentCreate(Input):
    request: str = Field(min_length=1, max_length=64)
    name: str = Field(min_length=1, max_length=120, pattern=r"^[a-zA-Z0-9_. -]+$")
    content: str = Field(max_length=65536)


class MembershipChange(Input):
    active: bool


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@contextmanager
def connect(path: Path):
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    try:
        with db:
            yield db
    finally:
        db.close()


def initialize(path: Path) -> dict[str, str]:
    """Seed fictional tenants and issue random lab tokens once; never overwrite membership."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tokens = {}
    with connect(path) as db:
        db.executescript(SCHEMA)
        for t in ("acme", "northwind", "meridian"):
            db.execute("INSERT OR IGNORE INTO tenants VALUES(?,?)", (t, t.title()))
            for role in ("admin", "employee", "approver", "auditor"):
                user = f"{t}-{role}"
                token = secrets.token_urlsafe(32)
                if db.execute("INSERT OR IGNORE INTO memberships(tenant,user,role,token_hash) VALUES(?,?,?,?)",
                              (t, user, role, digest(token))).rowcount:
                    tokens[user] = token
    path.chmod(0o600)
    return tokens


def create_app(path: Path) -> FastAPI:
    app = FastAPI(title="CloudFortress Product Security Lab", version="0.1.0")

    @app.middleware("http")
    async def headers(request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        return response

    def identity(authorization: Annotated[str | None, Header()] = None) -> dict:
        if not authorization or not authorization.startswith("Bearer ") or len(authorization) > 256:
            raise HTTPException(401, "Authentication required")
        with connect(path) as db:
            row = db.execute("SELECT tenant,user,role FROM memberships WHERE token_hash=? AND active=1",
                             (digest(authorization[7:]),)).fetchone()
        if not row:
            raise HTTPException(401, "Invalid token")
        return dict(row)

    def role(p, *allowed):
        if p["role"] not in allowed:
            raise HTTPException(403, "Forbidden")

    def event(db, p, action, obj):
        db.execute("INSERT INTO events(tenant,actor,action,object_id) VALUES(?,?,?,?)",
                   (p["tenant"], p["user"], action, obj))

    def resource(db, table, p, key):
        # Table comes only from fixed call sites, never the client.
        row = db.execute(f"SELECT * FROM {table} WHERE tenant=? AND id=?",
                         (p["tenant"], key)).fetchone()
        if row is None:
            raise HTTPException(404, "Not found")
        return dict(row)

    def records(table, p):
        with connect(path) as db:
            return [dict(x) for x in db.execute(f"SELECT * FROM {table} WHERE tenant=? ORDER BY id LIMIT 100",
                                               (p["tenant"],))]

    @app.get("/api/v1/tenant")
    def tenant(p: dict = Depends(identity)):
        return p

    @app.get("/api/v1/members")
    def members(p: dict = Depends(identity)):
        role(p, "admin", "auditor")
        with connect(path) as db:
            return [dict(x) for x in db.execute("SELECT user,role,active FROM memberships WHERE tenant=?",
                                               (p["tenant"],))]

    @app.patch("/api/v1/members/{user}")
    def membership(user: str, body: MembershipChange, p: dict = Depends(identity)):
        role(p, "admin")
        if user == p["user"]:
            raise HTTPException(409, "Cannot change own membership")
        with connect(path) as db:
            if not db.execute("UPDATE memberships SET active=? WHERE tenant=? AND user=?",
                              (body.active, p["tenant"], user)).rowcount:
                raise HTTPException(404, "Not found")
            event(db, p, "membership.changed", user)
        return {"active": body.active}

    @app.get("/api/v1/projects")
    def projects(p: dict = Depends(identity)):
        return records("projects", p)

    @app.post("/api/v1/projects", status_code=201)
    def add_project(body: Title, p: dict = Depends(identity)):
        role(p, "admin", "employee")
        key = secrets.token_hex(12)
        with connect(path) as db:
            db.execute("INSERT INTO projects VALUES(?,?,?,?)", (p["tenant"], key, body.title, p["user"]))
            event(db, p, "project.created", key)
            return resource(db, "projects", p, key)

    @app.get("/api/v1/projects/{key}")
    def project(key: str, p: dict = Depends(identity)):
        with connect(path) as db:
            return resource(db, "projects", p, key)

    @app.patch("/api/v1/projects/{key}")
    def edit_project(key: str, body: Title, p: dict = Depends(identity)):
        role(p, "admin", "employee")
        with connect(path) as db:
            old = resource(db, "projects", p, key)
            if p["role"] != "admin" and old["owner"] != p["user"]:
                raise HTTPException(403, "Forbidden")
            db.execute("UPDATE projects SET title=? WHERE tenant=? AND id=?", (body.title, p["tenant"], key))
            event(db, p, "project.updated", key)
            return resource(db, "projects", p, key)

    @app.get("/api/v1/requests")
    def requests(p: dict = Depends(identity)):
        return records("requests", p)

    @app.post("/api/v1/requests", status_code=201)
    def add_request(body: RequestCreate, p: dict = Depends(identity)):
        role(p, "admin", "employee")
        key = secrets.token_hex(12)
        with connect(path) as db:
            resource(db, "projects", p, body.project)
            db.execute("INSERT INTO requests(tenant,id,project,owner,title) VALUES(?,?,?,?,?)",
                       (p["tenant"], key, body.project, p["user"], body.title))
            event(db, p, "request.created", key)
            return resource(db, "requests", p, key)

    @app.get("/api/v1/requests/{key}")
    def get_request(key: str, p: dict = Depends(identity)):
        with connect(path) as db:
            return resource(db, "requests", p, key)

    @app.patch("/api/v1/requests/{key}")
    def edit_request(key: str, body: Title, p: dict = Depends(identity)):
        role(p, "admin", "employee")
        with connect(path) as db:
            old = resource(db, "requests", p, key)
            if old["owner"] != p["user"]:
                raise HTTPException(403, "Forbidden")
            if not db.execute("UPDATE requests SET title=? WHERE tenant=? AND id=? AND state='draft'",
                              (body.title, p["tenant"], key)).rowcount:
                raise HTTPException(409, "Invalid transition")
            event(db, p, "request.updated", key)
            return resource(db, "requests", p, key)

    @app.post("/api/v1/requests/{key}/close")
    def close_request(key: str, p: dict = Depends(identity)):
        role(p, "admin", "employee")
        with connect(path) as db:
            old = resource(db, "requests", p, key)
            if old["owner"] != p["user"]:
                raise HTTPException(403, "Forbidden")
            if not db.execute("UPDATE requests SET state='closed' WHERE tenant=? AND id=? AND state='approved'",
                              (p["tenant"], key)).rowcount:
                raise HTTPException(409, "Invalid transition")
            event(db, p, "request.closed", key)
            return resource(db, "requests", p, key)

    @app.post("/api/v1/requests/{key}/submit")
    def submit(key: str, p: dict = Depends(identity)):
        role(p, "admin", "employee")
        with connect(path) as db:
            old = resource(db, "requests", p, key)
            if old["owner"] != p["user"]:
                raise HTTPException(403, "Forbidden")
            if not db.execute("UPDATE requests SET state='submitted' WHERE tenant=? AND id=? AND state='draft'",
                              (p["tenant"], key)).rowcount:
                raise HTTPException(409, "Invalid transition")
            event(db, p, "request.submitted", key)
            return resource(db, "requests", p, key)

    def decision(key, p, state):
        role(p, "approver")
        with connect(path) as db:
            old = resource(db, "requests", p, key)
            if old["owner"] == p["user"]:
                raise HTTPException(403, "Independent approval required")
            if not db.execute("UPDATE requests SET state=? WHERE tenant=? AND id=? AND state='submitted'",
                              (state, p["tenant"], key)).rowcount:
                raise HTTPException(409, "Invalid transition")
            event(db, p, "request." + state, key)
            return resource(db, "requests", p, key)

    @app.post("/api/v1/requests/{key}/approve")
    def approve(key: str, p: dict = Depends(identity)):
        return decision(key, p, "approved")

    @app.post("/api/v1/requests/{key}/reject")
    def reject(key: str, p: dict = Depends(identity)):
        return decision(key, p, "rejected")

    @app.post("/api/v1/documents", status_code=201)
    def upload(body: DocumentCreate, p: dict = Depends(identity)):
        role(p, "employee", "admin")
        if body.name in (".", ".."):
            raise HTTPException(422, "Invalid name")
        key = secrets.token_hex(12)
        with connect(path) as db:
            resource(db, "requests", p, body.request)
            db.execute("INSERT INTO documents VALUES(?,?,?,?,?,?)",
                       (p["tenant"], key, body.request, p["user"], body.name, body.content))
            event(db, p, "document.created", key)
        return {"id": key, "name": body.name}

    @app.get("/api/v1/documents")
    def documents(p: dict = Depends(identity)):
        return [{k: v for k, v in x.items() if k != "content"} for x in records("documents", p)]

    @app.get("/api/v1/documents/{key}")
    def document(key: str, p: dict = Depends(identity)):
        with connect(path) as db:
            return resource(db, "documents", p, key)

    @app.get("/api/v1/documents/{key}/metadata")
    def document_metadata(key: str, p: dict = Depends(identity)):
        with connect(path) as db:
            row = resource(db, "documents", p, key)
            return {k: v for k, v in row.items() if k != "content"}

    @app.delete("/api/v1/documents/{key}")
    def remove_document(key: str, p: dict = Depends(identity)):
        role(p, "admin", "employee")
        with connect(path) as db:
            old = resource(db, "documents", p, key)
            if p["role"] != "admin" and old["owner"] != p["user"]:
                raise HTTPException(403, "Forbidden")
            db.execute("DELETE FROM documents WHERE tenant=? AND id=?", (p["tenant"], key))
            event(db, p, "document.deleted", key)
        return {"deleted": True}

    @app.get("/api/v1/audit")
    def audit(p: dict = Depends(identity)):
        role(p, "admin", "auditor")
        with connect(path) as db:
            return [dict(x) for x in db.execute("SELECT * FROM events WHERE tenant=? ORDER BY seq DESC LIMIT 100",
                                               (p["tenant"],))]

    return app
