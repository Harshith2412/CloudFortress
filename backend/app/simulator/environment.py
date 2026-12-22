"""Simulation provider: persists state, exposes observations, applies sanctioned changes, injects faults.

Controls never receive a pass/fail answer from here, only raw observations derived from state.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta

from sqlalchemy.orm import Session

from ..models import SimState
from .seed import build_seed


class StaleStateError(RuntimeError):
    pass


class SimEnvironment:
    source_class = "SIMULATED"

    def __init__(self, session: Session):
        self.session = session
        row = session.get(SimState, 1)
        if row is None:
            row = SimState(id=1, state=build_seed(), revision=0)
            session.add(row)
            session.commit()
        self._row = row
        self.state = copy.deepcopy(row.state)
        self._loaded_revision = row.revision

    # ---- persistence -------------------------------------------------
    def save(self) -> int:
        row = self.session.get(SimState, 1)
        if row.revision != self._loaded_revision:
            raise StaleStateError("simulator state changed concurrently")
        row.state = copy.deepcopy(self.state)
        row.revision += 1
        self.session.commit()
        self._loaded_revision = row.revision
        return row.revision

    def reset(self) -> None:
        self.state = build_seed()
        self.save()

    # ---- clock ------------------------------------------------------
    @property
    def now(self) -> datetime:
        return datetime.fromisoformat(self.state["clock"])

    def advance(self, seconds: int) -> None:
        self.state["clock"] = (self.now + timedelta(seconds=seconds)).isoformat()
        self.state["tick"] += 1
        for a in self.state["assets"]:
            if a["agent"]["installed"] and a["agent"]["heartbeat_age_s"] is not None and not a.get("_agent_stopped"):
                a["agent"]["heartbeat_age_s"] = 60  # running agents keep reporting
            elif a.get("_agent_stopped") and a["agent"]["heartbeat_age_s"] is not None:
                a["agent"]["heartbeat_age_s"] += seconds

    # ---- lookup -----------------------------------------------------
    def asset(self, key: str) -> dict:
        for a in self.state["assets"]:
            if key in (a["id"], a["name"], a["external_id"], a.get("hostname"), a.get("ip")):
                return a
        raise KeyError(key)

    def identity(self, key: str) -> dict:
        for i in self.state["identities"]:
            if key in (i["id"], i["username"]):
                return i
        raise KeyError(key)

    def find(self, coll: str, key: str, field: str = "id") -> dict:
        for x in self.state[coll]:
            if x.get(field) == key:
                return x
        raise KeyError(key)

    def source_available(self, name: str) -> bool:
        return bool(self.state["sources_available"].get(name, False))

    # ---- network reachability (default deny, first match) -----------
    def reachable(self, src_zone: str, dst_zone: str, port: int) -> bool:
        for r in self.state["network"]["rules"]:
            if r["src"] in (src_zone, "*") and r["dst"] in (dst_zone, "*") and r["port"] in (port, "*"):
                return r["action"] == "allow"
        return False

    def peer_can_reach(self, peer_id: str) -> bool:
        p = self.find("vpn_peers", peer_id)
        return p["has_access"] and not p["revoked"] and p["expires_in_days"] > 0
