"""Executable fixture-level posture controls; not an AWS authorization simulator."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

# Normalized observations from a future provider; bool means independently assessed evidence.
# Missing/invalid observations stay UNKNOWN. These are NOT direct AWS API fields.
CONTROLS = {
    "iam": [
        "root_use_approved", "root_mfa", "human_mfa", "inactive_keys_absent",
        "key_age_ok", "admin_wildcard_absent", "role_trust_approved", "cross_account_approved",
        "service_roles_scoped", "privilege_changes_approved",
    ],
    "network": [
        "ssh_private", "rdp_private", "app_ingress_approved", "database_ingress_scoped",
        "workloads_private", "private_routes_approved", "flow_logs_enabled", "ingress_gateway_only",
        "egress_approved",
    ],
    "ec2": ["metadata_tokens_required", "volume_encrypted", "instance_profile_scoped", "image_approved"],
    "s3": ["public_access_blocked", "bucket_private", "encryption_enabled", "tls_required",
           "versioning_enabled", "retention_approved", "access_scoped"],
    "logging": ["trail_enabled", "multi_region_trail", "audit_encrypted", "audit_write_scoped",
                "log_retention_approved", "alarms_configured"],
    "detection": ["guardduty_enabled", "securityhub_enabled"],
    "kms": ["key_policy_scoped", "rotation_approved", "key_active"],
    "lambda": ["execution_role_scoped", "secret_references_approved"],
    "workload": ["workload_identity_scoped"],
}
REMEDIABLE = {
    "network": {"ssh_private", "rdp_private", "database_ingress_scoped", "app_ingress_approved",
                "egress_approved", "flow_logs_enabled"},
    "s3": {"public_access_blocked", "bucket_private", "encryption_enabled", "versioning_enabled"},
    "logging": {"trail_enabled", "log_retention_approved"},
    "ec2": {"metadata_tokens_required"},
    "iam": {"admin_wildcard_absent"},
    "lambda": {"execution_role_scoped", "secret_references_approved"},
}


def assess(resource: dict) -> list[dict]:
    """Evaluate a normalized observation snapshot, with explicit evidence and applicability."""
    results = []
    for kind, fields in CONTROLS.items():
        for index, key in enumerate(fields, 1):
            observed = resource.get("observations", {}).get(key)
            status = "NOT_APPLICABLE" if resource["kind"] != kind else (
                "PASS" if observed is True else "FAIL" if observed is False else "UNKNOWN"
            )
            results.append({"id": f"AWS-{kind.upper()}-{index:02}", "field": key,
                            "resource_id": resource["id"], "status": status,
                            "observed": observed if isinstance(observed, bool) else None,
                            "verification_class": "SIMULATED"})
    return results


def fingerprint(resource: dict) -> str:
    return hashlib.sha256(json.dumps(resource, sort_keys=True).encode()).hexdigest()


@dataclass(frozen=True)
class Plan:
    resource: str
    kind: str
    field: str
    before: str
    requester: str


def preview(resource: dict, field: str, requester: str) -> Plan:
    if not resource["id"].startswith("sim:"):
        raise ValueError("Simulation scope required")
    if field not in REMEDIABLE.get(resource["kind"], set()):
        raise ValueError("Workflow unavailable")
    if resource.get("observations", {}).get(field) is not False:
        raise ValueError("Known failing evidence required")
    return Plan(resource["id"], resource["kind"], field, fingerprint(resource), requester)


def execute(resource: dict, plan: Plan, approver: str, authorized_approvers: set[str]) -> dict:
    """Return a new simulated snapshot; no cloud calls. Approval is supplied by trusted app/test context."""
    if approver not in authorized_approvers or approver == plan.requester:
        raise PermissionError("Independent authorized approval required")
    if resource["id"] != plan.resource or not plan.resource.startswith("sim:"):
        raise ValueError("Scope mismatch")
    if resource["kind"] != plan.kind or fingerprint(resource) != plan.before:
        raise ValueError("Stale plan")
    if plan.field not in REMEDIABLE.get(plan.kind, set()) or resource["observations"].get(plan.field) is not False:
        raise ValueError("Invalid plan")
    changed = {**resource, "observations": {**resource["observations"], plan.field: True}}
    if not any(r["field"] == plan.field and r["status"] == "PASS" for r in assess(changed)):
        raise RuntimeError("Verification failed; retain original snapshot")
    return changed


def observe_aws_fixture(resource_id: str, kind: str, payload: dict) -> dict:
    """Derive a subset of observations from AWS-shaped local configuration evidence."""
    if not resource_id.startswith("sim:"):
        raise ValueError("Only local fixtures supported")
    observed = {}
    if kind == "s3":
        block = payload.get("PublicAccessBlockConfiguration")
        keys = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
        if isinstance(block, dict) and all(isinstance(block.get(k), bool) for k in keys):
            observed["public_access_blocked"] = all(block[k] for k in keys)
        version = payload.get("Versioning")
        if version in ("Enabled", "Suspended"):
            observed["versioning_enabled"] = version == "Enabled"
        encryption = payload.get("ServerSideEncryptionConfiguration")
        if isinstance(encryption, dict) and isinstance(encryption.get("Rules"), list):
            observed["encryption_enabled"] = any(
                rule.get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm") in ("AES256", "aws:kms", "aws:kms:dsse")
                for rule in encryption["Rules"]
            )
    elif kind == "ec2":
        metadata = payload.get("MetadataOptions", {}).get("HttpTokens")
        if metadata in ("required", "optional"):
            observed["metadata_tokens_required"] = metadata == "required"
    elif kind == "network":
        rules = payload.get("IpPermissions")
        if isinstance(rules, list):
            for port, name in ((22, "ssh_private"), (3389, "rdp_private")):
                public = False
                for rule in rules:
                    protocol = str(rule.get("IpProtocol"))
                    allows = protocol == "-1" or (protocol in ("tcp", "6")
                        and isinstance(rule.get("FromPort"), int) and isinstance(rule.get("ToPort"), int)
                        and rule["FromPort"] <= port <= rule["ToPort"])
                    public |= allows and (any(r.get("CidrIp") == "0.0.0.0/0" for r in rule.get("IpRanges", []))
                                          or any(r.get("CidrIpv6") == "::/0" for r in rule.get("Ipv6Ranges", [])))
                observed[name] = not public
    elif kind == "logging":
        if isinstance(payload.get("IsLogging"), bool):
            observed["trail_enabled"] = payload["IsLogging"]
        if isinstance(payload.get("IsMultiRegionTrail"), bool):
            observed["multi_region_trail"] = payload["IsMultiRegionTrail"]
    return {"id": resource_id, "kind": kind, "observations": observed}
