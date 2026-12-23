"""Reproduce a safe local tenant, posture and artifact verification demonstration."""
import json
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from .app import create_app, initialize
from .artifacts import sign, verify
from .posture import assess, execute, observe_aws_fixture, preview


def main():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "lab.sqlite"
        tokens = initialize(path)
        api = TestClient(create_app(path))

        def request(method, url, user, **kw):
            return api.request(method, "/api/v1/" + url,
                               headers={"Authorization": "Bearer " + tokens[user]}, **kw)

        project = request("POST", "projects", "acme-employee", json={"title": "Local audit"}).json()
        denied = request("GET", "projects/" + project["id"], "northwind-employee").status_code
        ticket = request("POST", "requests", "acme-employee",
                         json={"title": "Review", "project": project["id"]}).json()
        submitted = request("POST", f"requests/{ticket['id']}/submit", "acme-employee").status_code
        approved = request("POST", f"requests/{ticket['id']}/approve", "acme-approver").json()["state"]
        snapshot = observe_aws_fixture("sim:sg", "network", {"IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        ]})
        plan = preview(snapshot, "ssh_private", "operator")
        after = execute(snapshot, plan, "reviewer", {"reviewer"})
        before_state = next(x["status"] for x in assess(snapshot) if x["field"] == "ssh_private")
        after_state = next(x["status"] for x in assess(after) if x["field"] == "ssh_private")
        secret = Ed25519PrivateKey.generate()
        artifact = b"local example release"
        record, signature = sign(artifact, "demo-revision", secret)
        valid = verify(artifact, "demo-revision", record, signature, secret.public_key())
        altered = verify(artifact + b"changed", "demo-revision", record, signature, secret.public_key())
        summary = {"profile": "local API + simulated posture", "cross_tenant_status": denied,
                   "submit_status": submitted, "approval_state": approved, "posture_before": before_state,
                   "posture_after": after_state, "valid_signature": valid, "altered_signature": altered}
        assert denied == 404 and submitted == 200 and approved == "approved"
        assert before_state == "FAIL" and after_state == "PASS" and valid and not altered
        print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
