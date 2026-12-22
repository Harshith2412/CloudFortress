import json
import time

import jwt
import pytest
from app.auth.core import AuthError, OIDCVerifier, SimAuthority, bootstrap_operators, check_password, hash_password, load_operators
from app.config import Settings
from cryptography.hazmat.primitives.asymmetric import rsa

KEY = "s" * 48


@pytest.fixture
def authority(tmp_path):
    bootstrap_operators(tmp_path / "ops.json", {"admin1": "pw-admin-123456", "analyst1": "pw-an-123456"})
    return SimAuthority(KEY, load_operators(tmp_path / "ops.json"), "cloudfortress-api", 60)


def test_password_hash_roundtrip():
    h = hash_password("correct horse")
    assert check_password("correct horse", h) and not check_password("wrong", h)


def test_login_and_verify(authority):
    p = authority.verify(authority.login("admin1", "pw-admin-123456"))
    assert p.sub == "admin1" and "admin" in p.roles and p.in_scope("Finance")


def test_bad_password_rejected(authority):
    with pytest.raises(AuthError):
        authority.login("admin1", "nope")


def test_expired_token_rejected(authority):
    with pytest.raises(AuthError):
        authority.verify(authority.issue("admin1", ["admin"], ["*"], ttl=-10))


def test_wrong_audience_rejected(authority):
    t = jwt.encode({"iss": "cloudfortress-sim", "aud": "other", "sub": "admin1", "iat": int(time.time()), "nbf": int(time.time()),
                    "exp": int(time.time()) + 60, "roles": ["admin"], "departments": ["*"]}, KEY, algorithm="HS256")
    with pytest.raises(AuthError):
        authority.verify(t)


def test_tampered_signature_rejected(authority):
    t = authority.issue("analyst1", ["analyst"], ["*"])
    h, p, s = t.split(".")
    with pytest.raises(AuthError):
        authority.verify(f"{h}.{p}.{s[:-2]}AA")


def test_token_cannot_escalate_roles(authority):
    p = authority.verify(authority.issue("analyst1", ["analyst", "admin"], ["*"]))
    assert p.roles == {"analyst"}


def test_alg_none_rejected(authority):
    t = jwt.encode({"sub": "admin1"}, key=None, algorithm="none")
    with pytest.raises(AuthError):
        authority.verify(t)


def test_sim_mode_fails_closed_outside_simulation():
    with pytest.raises(ValueError):
        Settings(profile="local-core", auth_mode="sim")


def _rsa():
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(k.public_key()))
    jwk["kid"] = "k1"
    return k, {"keys": [jwk]}


def _oidc_token(k, **over):
    now = int(time.time())
    c = {"iss": "https://idp.lab.internal/realms/cf", "aud": "cloudfortress-api", "sub": "u1", "preferred_username": "ana",
         "iat": now, "exp": now + 60, "realm_access": {"roles": ["analyst", "offline_access"]}, "departments": ["Finance"]}
    c.update(over)
    return jwt.encode(c, k, algorithm="RS256", headers={"kid": "k1"})


def test_oidc_valid_token():
    k, jwks = _rsa()
    p = OIDCVerifier("https://idp.lab.internal/realms/cf", "cloudfortress-api", jwks=jwks).verify(_oidc_token(k))
    assert p.sub == "ana" and p.roles == {"analyst"} and p.departments == {"Finance"}


@pytest.mark.parametrize("over", [{"iss": "https://evil/realms/cf"}, {"aud": "other"}, {"exp": int(time.time()) - 5},
                                  {"realm_access": {"roles": ["offline_access"]}}])
def test_oidc_invalid_claims(over):
    k, jwks = _rsa()
    with pytest.raises(AuthError):
        OIDCVerifier("https://idp.lab.internal/realms/cf", "cloudfortress-api", jwks=jwks).verify(_oidc_token(k, **over))


def test_oidc_wrong_key_and_hs256_confusion():
    k, jwks = _rsa()
    k2, _ = _rsa()
    v = OIDCVerifier("https://idp.lab.internal/realms/cf", "cloudfortress-api", jwks=jwks)
    with pytest.raises(AuthError):
        v.verify(_oidc_token(k2))
    with pytest.raises(AuthError):
        v.verify(jwt.encode({"sub": "x"}, "secret", algorithm="HS256", headers={"kid": "k1"}))
