import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from product_security.artifacts import sign, verify
from product_security.posture import CONTROLS, REMEDIABLE, assess, execute, preview


@pytest.mark.parametrize("kind,field", [(k, f) for k, fields in CONTROLS.items() for f in fields])
def test_control_evaluates_true_false_unknown(kind, field):
    for observed, expected in [(True, "PASS"), (False, "FAIL"), (None, "UNKNOWN"), ("true", "UNKNOWN")]:
        resource = {"id": "sim:test", "kind": kind, "observations": {field: observed}}
        row = next(r for r in assess(resource) if r["field"] == field)
        assert row["status"] == expected
        assert row["verification_class"] == "SIMULATED"


@pytest.mark.parametrize("kind,field", [(k, f) for k, fields in REMEDIABLE.items() for f in fields])
def test_simulated_remediation_requires_authorization_and_fresh_plan(kind, field):
    resource = {"id": "sim:test", "kind": kind, "observations": {field: False}}
    plan = preview(resource, field, "operator")
    with pytest.raises(PermissionError):
        execute(resource, plan, "operator", {"operator"})
    with pytest.raises(PermissionError):
        execute(resource, plan, "stranger", {"reviewer"})
    with pytest.raises(ValueError):
        execute({**resource, "id": "live:test"}, plan, "reviewer", {"reviewer"})
    with pytest.raises(ValueError):
        execute({**resource, "observations": {field: True}}, plan, "reviewer", {"reviewer"})
    changed = execute(resource, plan, "reviewer", {"reviewer"})
    assert resource["observations"][field] is False
    assert changed["observations"][field] is True


def test_unknown_cannot_be_remediated():
    with pytest.raises(ValueError):
        preview({"id": "sim:x", "kind": "s3", "observations": {}}, "bucket_private", "operator")


def test_artifact_integrity():
    key = Ed25519PrivateKey.generate()
    record, signature = sign(b"candidate", "revision", key)
    assert verify(b"candidate", "revision", record, signature, key.public_key())
    assert not verify(b"modified", "revision", record, signature, key.public_key())
    assert not verify(b"candidate", "other", record, signature, key.public_key())
    assert not verify(b"candidate", "revision", record, signature, Ed25519PrivateKey.generate().public_key())
    assert not verify(b"candidate", "revision", record, b"bad", key.public_key())


def test_aws_shaped_security_group():
    from product_security.posture import observe_aws_fixture
    row = observe_aws_fixture("sim:sg", "network", {"IpPermissions": [
        {"IpProtocol": "tcp", "FromPort": 20, "ToPort": 25, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}
    ]})
    assert row["observations"] == {"ssh_private": False, "rdp_private": True}
    assert observe_aws_fixture("sim:sg", "network", {})["observations"] == {}


def test_aws_shaped_storage():
    from product_security.posture import observe_aws_fixture
    payload = {"PublicAccessBlockConfiguration": {"BlockPublicAcls": True, "IgnorePublicAcls": True,
               "BlockPublicPolicy": True, "RestrictPublicBuckets": False}, "Versioning": "Enabled"}
    row = observe_aws_fixture("sim:s3", "s3", payload)
    assert row["observations"] == {"public_access_blocked": False, "versioning_enabled": True}


def test_aws_shaped_metadata_logging():
    from product_security.posture import observe_aws_fixture
    assert observe_aws_fixture("sim:ec2", "ec2", {"MetadataOptions": {"HttpTokens": "optional"}})["observations"] == {
        "metadata_tokens_required": False}
    assert observe_aws_fixture("sim:trail", "logging", {"IsLogging": False, "IsMultiRegionTrail": True})["observations"] == {
        "trail_enabled": False, "multi_region_trail": True}
