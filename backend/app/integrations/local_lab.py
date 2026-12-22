"""Local, real (LIVE_LOCAL) lab backends used when the upstream tools are not installed:
  - LocalPKI: offline lab CA + leaf issuance/verification (step-ca / OpenSSL stand-in, uses `cryptography`)
  - LocalSecretStore: encrypted, versioned KV file (OpenBao stand-in for the simulation profile)
  - LocalBackup: encrypted archive + manifest, restore into isolated directory (Restic/Borg stand-in)
These operate on real files under the lab runtime directory; they never touch host system paths.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import secrets
import tarfile
import time
from datetime import datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def _confined(root: Path, *parts: str) -> Path:
    p = root.joinpath(*parts).resolve()
    if root.resolve() not in (p, *p.parents):
        raise ValueError("path escapes lab runtime")
    return p


class LocalPKI:
    def __init__(self, root: Path):
        self.root = _confined(root, "pki")
        self.root.mkdir(parents=True, exist_ok=True)

    def ensure_ca(self, now: datetime):
        kp, cp = self.root / "ca.key", self.root / "ca.crt"
        if kp.exists() and cp.exists():
            return
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CloudFortress Lab Root CA (synthetic)")])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
                .not_valid_after(now + timedelta(days=3650))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .sign(key, hashes.SHA256()))
        kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        os.chmod(kp, 0o600)
        cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))

    def issue(self, name: str, now: datetime, days: int = 90) -> dict:
        self.ensure_ca(now)
        ca_key = serialization.load_pem_private_key((self.root / "ca.key").read_bytes(), None)
        ca = x509.load_pem_x509_certificate((self.root / "ca.crt").read_bytes())
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
                .issuer_name(ca.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=days))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
                .sign(ca_key, hashes.SHA256()))
        d = _confined(self.root, "leaf")
        d.mkdir(exist_ok=True)
        (d / f"{name}.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                          serialization.NoEncryption()))
        os.chmod(d / f"{name}.key", 0o600)
        (d / f"{name}.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        return {"serial": format(cert.serial_number, "x"), "not_after": cert.not_valid_after_utc.isoformat()}

    def read(self, name: str) -> bytes | None:
        p = _confined(self.root, "leaf", f"{name}.crt")
        return p.read_bytes() if p.exists() else None

    def restore(self, name: str, pem: bytes | None) -> None:
        p = _confined(self.root, "leaf", f"{name}.crt")
        if pem is None:
            p.unlink(missing_ok=True)
        else:
            p.write_bytes(pem)

    def verify(self, name: str, now: datetime) -> dict:
        pem = self.read(name)
        if pem is None:
            return {"present": False, "chain_valid": False, "days_remaining": None}
        cert = x509.load_pem_x509_certificate(pem)
        ca = x509.load_pem_x509_certificate((self.root / "ca.crt").read_bytes())
        try:
            cert.verify_directly_issued_by(ca)
            chain = cert.not_valid_before_utc <= now <= cert.not_valid_after_utc
        except Exception:
            chain = False
        return {"present": True, "chain_valid": chain, "serial": format(cert.serial_number, "x"),
                "days_remaining": (cert.not_valid_after_utc - now).days}


class LocalSecretStore:
    def __init__(self, root: Path, key: bytes | None = None):
        self.dir = _confined(root, "secrets")
        self.dir.mkdir(parents=True, exist_ok=True)
        kp = self.dir / ".kek"
        if key is None:
            if not kp.exists():
                kp.write_bytes(Fernet.generate_key())
                os.chmod(kp, 0o600)
            key = kp.read_bytes()
        self.f = Fernet(key)
        self.path = self.dir / "kv.enc"

    def _load(self) -> dict:
        return json.loads(self.f.decrypt(self.path.read_bytes())) if self.path.exists() else {}

    def _save(self, d: dict) -> None:
        self.path.write_bytes(self.f.encrypt(json.dumps(d).encode()))
        os.chmod(self.path, 0o600)

    def ensure(self, ref: str, version: int) -> None:
        d = self._load()
        if ref not in d:
            d[ref] = {str(version): secrets.token_urlsafe(32)}
            self._save(d)

    def new_version(self, ref: str) -> int:
        d = self._load()
        versions = d.setdefault(ref, {})
        v = max((int(k) for k in versions), default=0) + 1
        versions[str(v)] = secrets.token_urlsafe(32)
        self._save(d)
        return v

    def fingerprint(self, ref: str, version: int) -> str | None:
        v = self._load().get(ref, {}).get(str(version))
        return hashlib.sha256(v.encode()).hexdigest()[:12] if v else None

    def all_values(self) -> list[str]:
        return [v for versions in self._load().values() for v in versions.values()]


class LocalBackup:
    def __init__(self, root: Path):
        self.root = root
        self.data = _confined(root, "data")
        self.bdir = _confined(root, "backups")
        for d in (self.data, self.bdir):
            d.mkdir(parents=True, exist_ok=True)
        kp = self.bdir / ".key"
        if not kp.exists():
            kp.write_bytes(Fernet.generate_key())
            os.chmod(kp, 0o600)
        self.f = Fernet(kp.read_bytes())

    def seed_dataset(self, name: str, records: int, seed: int = 7) -> dict:
        import random
        rnd = random.Random(seed)
        p = _confined(self.data, f"{name}.csv")
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["entry_id", "account", "amount_cents", "memo"])
        for i in range(records):
            w.writerow([f"L{i:05d}", f"ACCT-{rnd.randint(1000, 9999)}", rnd.randint(100, 10_000_000), "synthetic"])
        p.write_text(buf.getvalue())
        return self.describe(p)

    @staticmethod
    def describe(p: Path) -> dict:
        b = p.read_bytes()
        return {"sha256": hashlib.sha256(b).hexdigest(), "records": max(0, b.decode().count("\n") - 1), "bytes": len(b)}

    def backup(self, name: str) -> dict:
        src = _confined(self.data, f"{name}.csv")
        meta = self.describe(src)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            tar.add(src, arcname=f"{name}.csv")
        bid = f"{name}-{int(time.time() * 1000)}"
        (self.bdir / f"{bid}.tgz.enc").write_bytes(self.f.encrypt(buf.getvalue()))
        (self.bdir / f"{bid}.manifest.json").write_text(json.dumps({"id": bid, "dataset": name, **meta}))
        return {"id": bid, **meta}

    def latest(self, name: str) -> dict | None:
        ms = sorted(self.bdir.glob(f"{name}-*.manifest.json"))
        return json.loads(ms[-1].read_text()) if ms else None

    def restore(self, backup_id: str, dest: Path) -> dict:
        t0 = time.perf_counter()
        man = json.loads(_confined(self.bdir, f"{backup_id}.manifest.json").read_text())
        blob = self.f.decrypt(_confined(self.bdir, f"{backup_id}.tgz.enc").read_bytes())
        dest.mkdir(parents=True, exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tar:
            for m in tar.getmembers():
                if not m.isfile() or "/" in m.name or m.name.startswith("."):
                    raise ValueError("unsafe archive member")
            tar.extractall(dest, filter="data")
        got = self.describe(dest / f"{man['dataset']}.csv")
        return {"manifest": man, "restored": got, "verified": got["sha256"] == man["sha256"] and got["records"] == man["records"],
                "seconds": round(time.perf_counter() - t0, 4)}
