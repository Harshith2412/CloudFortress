import os
import subprocess
import sys
from pathlib import Path

from app import models  # noqa: F401
from app.db import Base
from sqlalchemy import create_engine, inspect

BACKEND = Path(__file__).resolve().parents[1]


def _alembic(url, *args):
    env = {**os.environ, "CF_DATABASE_URL": url}
    return subprocess.run([sys.executable, "-m", "alembic", *args], cwd=BACKEND, env=env, capture_output=True, text=True, timeout=120)


def test_upgrade_matches_models_and_downgrade(tmp_path):
    url = f"sqlite:///{tmp_path}/m.db"
    r = _alembic(url, "upgrade", "head")
    assert r.returncode == 0, r.stderr
    insp = inspect(create_engine(url))
    tables = set(insp.get_table_names()) - {"alembic_version"}
    assert tables == set(Base.metadata.tables)
    for t, tbl in Base.metadata.tables.items():
        assert {c["name"] for c in insp.get_columns(t)} == {c.name for c in tbl.columns}, t
    r = _alembic(url, "check")
    assert r.returncode == 0, r.stdout + r.stderr  # no drift between models and migrations
    r = _alembic(url, "downgrade", "base")
    assert r.returncode == 0 and set(inspect(create_engine(url)).get_table_names()) <= {"alembic_version"}
