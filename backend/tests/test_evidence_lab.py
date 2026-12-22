import shutil
import subprocess
from datetime import datetime, timezone

import pytest
from app.db import Database
from app.evidence import audit
from app.evidence.store import EvidenceStore, redact
from app.integrations.dlp import scan
from app.integrations.local_lab import LocalBackup, LocalPKI, LocalSecretStore
from app.integrations.nft import render
from app.models import AuditEvent
from app.simulator.seed import ZONE_POLICY
from sqlalchemy import update

NOW = datetime(2026, 12, 1, 9, tzinfo=timezone.utc)


@pytest.fixture
def db(tmp_path):
    d = Database(f"sqlite:///{tmp_path}/t.db")
    d.create_all()
    return d.SessionLocal()


def test_redaction_patterns_and_keys():
    out = redact({"password": "x", "note": "token=abcdefghijklmnop", "nested": ["-----BEGIN RSA PRIVATE KEY-----"], "secret_ref": "kv/a"},
                 ["known-value-1"])
    assert out["password"] == "[REDACTED]" and "abcdefghijklmnop" not in out["note"] and out["nested"] == ["[REDACTED]"]
    assert out["secret_ref"] == "kv/a" and redact("x known-value-1 y", ["known-value-1"]) == "x [REDACTED] y"


def test_evidence_hash_and_tamper_detection(db, tmp_path):
    st = EvidenceStore(tmp_path / "ev")
    ev = st.put(db, "t", {"a": 1}, "SIMULATED", NOW.replace(tzinfo=None))
    assert st.verify(ev) == ev.sha256
    (st.root / ev.path).write_text('{"a": 2}')
    assert st.verify(ev) != ev.sha256


def test_evidence_path_traversal_rejected(tmp_path):
    with pytest.raises(ValueError):
        EvidenceStore(tmp_path)._safe_path("../../etc/passwd")


def test_audit_chain_detects_tampering(db):
    for i in range(3):
        audit.append(db, "a", "x", str(i), "c", {"i": i})
    db.commit()
    assert audit.verify_chain(db)["ok"]
    db.execute(update(AuditEvent).where(AuditEvent.seq == 2).values(actor="mallory"))
    db.commit()
    r = audit.verify_chain(db)
    assert not r["ok"] and r["broken_at_seq"] == 2


def test_pki_issue_verify_and_expiry(tmp_path):
    pki = LocalPKI(tmp_path)
    pki.issue("svc.lab.internal", NOW, days=10)
    v = pki.verify("svc.lab.internal", NOW)
    assert v["chain_valid"] and v["days_remaining"] == 10
    from datetime import timedelta
    assert not pki.verify("svc.lab.internal", NOW + timedelta(days=11))["chain_valid"]


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl CLI not installed")
def test_openssl_verifies_issued_cert(tmp_path):
    pki = LocalPKI(tmp_path)
    pki.issue("hr-portal.lab.internal", datetime.now(timezone.utc), days=30)
    r = subprocess.run(["openssl", "verify", "-CAfile", str(pki.root / "ca.crt"), str(pki.root / "leaf" / "hr-portal.lab.internal.crt")],
                       capture_output=True, text=True, timeout=20, check=False)
    assert r.returncode == 0 and "OK" in r.stdout


def test_secret_store_versions_and_encryption(tmp_path):
    s = LocalSecretStore(tmp_path)
    s.ensure("kv/a", 1)
    v = s.new_version("kv/a")
    assert v == 2 and s.fingerprint("kv/a", 2) != s.fingerprint("kv/a", 1)
    raw = (tmp_path / "secrets" / "kv.enc").read_bytes()
    assert all(val.encode() not in raw for val in s.all_values())


def test_backup_restore_verifies_checksum(tmp_path):
    b = LocalBackup(tmp_path)
    meta = b.seed_dataset("ds", 250)
    bk = b.backup("ds")
    res = b.restore(bk["id"], tmp_path / "restore" / "x")
    assert res["verified"] and res["restored"]["records"] == 250 == meta["records"]


def test_backup_tamper_detected(tmp_path):
    from cryptography.fernet import InvalidToken
    b = LocalBackup(tmp_path)
    b.seed_dataset("ds", 10)
    bk = b.backup("ds")
    p = b.bdir / f"{bk['id']}.tgz.enc"
    p.write_bytes(p.read_bytes()[:-5] + b"AAAAA")
    with pytest.raises(InvalidToken):
        b.restore(bk["id"], tmp_path / "r")


def test_dlp_scan_finds_unauthorized_canary(tmp_path):
    (tmp_path / "srv/hr/secure").mkdir(parents=True)
    (tmp_path / "srv/hr/secure/a.txt").write_text("CFCANARY-0123456789abcdef")
    (tmp_path / "public").mkdir()
    (tmp_path / "public/b.txt").write_text("x CFCANARY-fedcba9876543210 y")
    hits = scan(tmp_path, ["/srv/hr/secure"])
    assert sorted((h["path"], h["authorized"]) for h in hits) == [("/public", False), ("/srv/hr/secure", True)]


def test_nft_render_default_drop_and_rules():
    out = render(ZONE_POLICY)
    assert "policy drop;" in out and "ip saddr 10.10.0.0/16 ip daddr 10.20.0.0/16 tcp dport 443 accept" in out
    assert "internet" not in out
