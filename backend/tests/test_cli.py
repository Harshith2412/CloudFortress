import subprocess
import sys
from pathlib import Path

from conftest import PASSWORDS

ROOT = Path(__file__).resolve().parents[2]


def run(settings, user, *args):
    env = {"CF_PROFILE": "simulation", "CF_AUTH_MODE": "sim", "CF_DATABASE_URL": settings.database_url, "CF_SIM_SIGNING_KEY": "k" * 48,
           "CF_LAB_RUNTIME_DIR": settings.lab_runtime_dir, "CF_EVIDENCE_DIR": settings.evidence_dir, "CF_USER": user,
           "CF_PASSWORD": PASSWORDS[user], "PATH": "/usr/bin:/bin"}
    return subprocess.run([sys.executable, str(ROOT / "cli" / "cloudfortress.py"), "--local", *args], env=env, capture_output=True,
                          text=True, timeout=120)


def test_cli_enforces_backend_roles(settings):
    assert run(settings, "admin1", "seed", "--reset").returncode == 0
    r = run(settings, "analyst1", "fault", "sensor_stale")
    assert r.returncode == 1 and "permission" in r.stdout
    r = run(settings, "analyst1", "assess")
    assert r.returncode == 0 and '"run_id"' in r.stdout
    r = run(settings, "analyst1", "findings")
    assert r.returncode == 0 and "IAM-06" in r.stdout
