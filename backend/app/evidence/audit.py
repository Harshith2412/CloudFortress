"""Hash-chained audit log. Not immutable storage: a DB administrator can rewrite rows, but any rewrite of
content or order without recomputing the whole chain is detected by verify_chain()."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import AuditEvent

GENESIS = "0" * 64


def _digest(prev: str, at: datetime, actor: str, action: str, target: str, cid: str, detail: dict) -> str:
    body = json.dumps({"prev": prev, "at": at.isoformat(), "actor": actor, "action": action, "target": target,
                       "cid": cid, "detail": detail}, sort_keys=True, default=str)
    return hashlib.sha256(body.encode()).hexdigest()


def append(db: Session, actor: str, action: str, target: str, correlation_id: str, detail: dict | None = None,
           at: datetime | None = None) -> AuditEvent:
    detail = detail or {}
    last = db.execute(select(AuditEvent).order_by(AuditEvent.seq.desc()).limit(1)).scalar_one_or_none()
    prev = last.hash if last else GENESIS
    at = (at or datetime.now(timezone.utc)).replace(tzinfo=None, microsecond=0)
    ev = AuditEvent(at=at, actor=actor, action=action, target=target, correlation_id=correlation_id, detail=detail,
                    prev_hash=prev, hash=_digest(prev, at, actor, action, target, correlation_id, detail))
    db.add(ev)
    db.flush()
    return ev


def verify_chain(db: Session) -> dict:
    prev = GENESIS
    n = 0
    for ev in db.execute(select(AuditEvent).order_by(AuditEvent.seq)).scalars():
        n += 1
        if ev.prev_hash != prev or ev.hash != _digest(prev, ev.at, ev.actor, ev.action, ev.target, ev.correlation_id, ev.detail):
            return {"ok": False, "checked": n, "broken_at_seq": ev.seq}
        prev = ev.hash
    return {"ok": True, "checked": n, "head": prev}
