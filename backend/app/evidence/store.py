"""Evidence store: redact, serialise canonically, hash, persist file + metadata row."""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime
from pathlib import Path

from sqlalchemy.orm import Session

from ..models import Evidence
from ..policies.evaluators import SECRET_PATTERNS

REDACTED = "[REDACTED]"
SENSITIVE_KEYS = re.compile(r"(?i)(password|secret|token|private_key|api_key|credential)")


def redact(obj, known_values: list[str] | None = None):
    known = [v for v in (known_values or []) if v]
    if isinstance(obj, dict):
        return {k: (REDACTED if SENSITIVE_KEYS.search(k) and isinstance(v, str) and not k.endswith("_ref")
                    else redact(v, known)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(x, known) for x in obj]
    if isinstance(obj, str):
        s = obj
        for p in SECRET_PATTERNS:
            s = p.sub(REDACTED, s)
        for v in known:
            s = s.replace(v, REDACTED)
        return s
    return obj


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, indent=2, default=str).encode()


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class EvidenceStore:
    def __init__(self, root: str | Path):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def _safe_path(self, name: str) -> Path:
        if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,120}", name):
            raise ValueError("invalid evidence file name")
        p = (self.root / name).resolve()
        if self.root not in p.parents:
            raise ValueError("path traversal rejected")
        return p

    def put(self, db: Session, kind: str, payload: dict, source_class: str, at: datetime,
            known_secrets: list[str] | None = None, meta: dict | None = None) -> Evidence:
        eid = f"EV-{uuid.uuid4().hex[:16]}"
        body = canonical(redact(payload, known_secrets))
        path = self._safe_path(f"{eid}.json")
        path.write_bytes(body)
        ev = Evidence(id=eid, kind=kind, source_class=source_class, sha256=sha256_bytes(body),
                      path=path.name, created_at=at, meta=meta or {})
        db.add(ev)
        db.flush()
        return ev

    def read_text(self, ev: Evidence) -> str:
        return self._safe_path(ev.path).read_text()

    def verify(self, ev: Evidence) -> str:
        p = self._safe_path(ev.path)
        return sha256_bytes(p.read_bytes()) if p.exists() else "missing"
