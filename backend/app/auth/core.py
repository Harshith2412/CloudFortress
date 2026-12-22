"""Authentication and authorization.

sim mode (simulation profile only): HS256 tokens signed with a per-install random key, issued after
password verification against locally bootstrapped operator credentials (scrypt hashes).
oidc mode: RS256 tokens verified against the issuer JWKS (Keycloak realm in local-core): issuer,
audience, signature, exp/nbf/iat required. Roles come from realm_access.roles; department scope from
the `departments` claim. Authorization is always enforced server-side.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path

import jwt

ROLES = ("admin", "analyst", "operator", "approver", "auditor", "service")
PERMISSIONS: dict[str, set[str]] = {
    "read": {"admin", "analyst", "operator", "approver", "auditor"},
    "read_audit": {"admin", "auditor"},
    "ingest": {"admin", "analyst", "service"},
    "assess": {"admin", "analyst", "operator"},
    "plan": {"admin", "operator"},
    "approve": {"approver"},
    "execute": {"admin", "operator"},
    "exception_request": {"admin", "analyst"},
    "exception_approve": {"approver"},
    "incident": {"admin", "analyst"},
    "inventory_write": {"admin", "analyst", "service"},
    "lab_admin": {"admin"},
    "report": {"admin", "analyst", "auditor"},
}


class AuthError(Exception):
    pass


@dataclass
class Principal:
    sub: str
    roles: set[str]
    departments: set[str] = field(default_factory=set)
    auth_mode: str = "sim"

    def can(self, perm: str) -> bool:
        return bool(self.roles & PERMISSIONS[perm])

    def in_scope(self, department: str | None) -> bool:
        return "*" in self.departments or (department is not None and department in self.departments)


def hash_password(pw: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return f"scrypt${salt.hex()}${dk.hex()}"


def check_password(pw: str, stored: str) -> bool:
    try:
        _, salt, dk = stored.split("$")
    except ValueError:
        return False
    cand = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1, dklen=32)
    return hmac.compare_digest(cand.hex(), dk)


class SimAuthority:
    issuer = "cloudfortress-sim"

    def __init__(self, signing_key: str, operators: dict, audience: str, ttl: int):
        if len(signing_key) < 32:
            raise AuthError("sim signing key must be >= 32 chars")
        self.key, self.operators, self.audience, self.ttl = signing_key, operators, audience, ttl

    def login(self, username: str, password: str) -> str:
        op = self.operators.get(username)
        # constant work even for unknown users
        stored = op["password_hash"] if op else "scrypt$00$00"
        ok = check_password(password, stored) and op is not None and not op.get("disabled")
        if not ok:
            raise AuthError("invalid credentials")
        return self.issue(username, op["roles"], op["departments"])

    def issue(self, sub: str, roles: list[str], departments: list[str], ttl: int | None = None, **extra) -> str:
        now = int(time.time())
        claims = {"iss": self.issuer, "aud": self.audience, "sub": sub, "iat": now, "nbf": now,
                  "exp": now + (ttl if ttl is not None else self.ttl), "roles": roles, "departments": departments,
                  "jti": secrets.token_hex(8)}
        claims.update(extra)
        return jwt.encode(claims, self.key, algorithm="HS256")

    def verify(self, token: str) -> Principal:
        try:
            c = jwt.decode(token, self.key, algorithms=["HS256"], audience=self.audience, issuer=self.issuer,
                           options={"require": ["exp", "iat", "nbf", "sub", "aud", "iss"]})
        except jwt.PyJWTError as e:
            raise AuthError(f"invalid token: {type(e).__name__}") from e
        op = self.operators.get(c["sub"])
        if op is None or op.get("disabled"):
            raise AuthError("unknown or disabled principal")
        roles = set(c.get("roles", [])) & set(op["roles"])  # token cannot grant more than the directory
        if not roles or not roles <= set(ROLES):
            raise AuthError("no valid roles")
        return Principal(c["sub"], roles, set(c.get("departments", [])) & set(op["departments"]), "sim")


class OIDCVerifier:
    def __init__(self, issuer: str, audience: str, jwks: dict | None = None, jwks_url: str | None = None):
        self.issuer, self.audience = issuer, audience
        self._jwks = jwks
        self._client = jwt.PyJWKClient(jwks_url, cache_keys=True, timeout=5) if (jwks_url and not jwks) else None

    def _key(self, token: str):
        if self._client:
            return self._client.get_signing_key_from_jwt(token).key
        kid = jwt.get_unverified_header(token).get("kid")
        for k in self._jwks["keys"]:
            if k.get("kid") == kid:
                return jwt.PyJWK(k).key
        raise AuthError("signing key not found")

    def verify(self, token: str) -> Principal:
        try:
            hdr = jwt.get_unverified_header(token)
            if hdr.get("alg") not in ("RS256", "ES256"):
                raise AuthError("disallowed algorithm")
            c = jwt.decode(token, self._key(token), algorithms=["RS256", "ES256"], audience=self.audience,
                           issuer=self.issuer, options={"require": ["exp", "iat", "sub", "aud", "iss"]})
        except jwt.PyJWTError as e:
            raise AuthError(f"invalid token: {type(e).__name__}") from e
        roles = set((c.get("realm_access") or {}).get("roles", [])) & set(ROLES)
        if not roles:
            raise AuthError("no CloudFortress roles in token")
        return Principal(c.get("preferred_username", c["sub"]), roles, set(c.get("departments", [])), "oidc")


def load_operators(path: Path) -> dict:
    return json.loads(path.read_text()) if path.exists() else {}


DEFAULT_OPERATORS = {
    "admin1": (["admin"], ["*"]), "analyst1": (["analyst"], ["*"]), "analyst-fin": (["analyst"], ["Finance"]),
    "operator1": (["operator"], ["*"]), "operator-eng": (["operator"], ["Engineering"]),
    "approver1": (["approver"], ["*"]), "approver2": (["approver"], ["*"]), "auditor1": (["auditor"], ["*"]),
    "svc-collector": (["service"], ["*"]),
}


def bootstrap_operators(path: Path, passwords: dict[str, str] | None = None) -> dict[str, str]:
    """Create operator directory with random passwords. Returns plaintext passwords ONCE for the caller."""
    plain = {}
    ops = {}
    for name, (roles, depts) in DEFAULT_OPERATORS.items():
        pw = (passwords or {}).get(name) or secrets.token_urlsafe(18)
        plain[name] = pw
        ops[name] = {"roles": roles, "departments": depts, "password_hash": hash_password(pw)}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(ops, indent=2))
    os.chmod(path, 0o600)
    return plain
