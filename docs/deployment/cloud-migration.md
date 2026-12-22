# Cloud migration guide (optional, AWS example)

**Cost warning.** Applying creates billable resources (a t3.small instance, EBS, possibly NAT/data transfer). Nothing is created unless
`deploy_enabled = true` is set explicitly. Nothing in this repository has been applied.

| local component | hosted mapping |
|---|---|
| uvicorn + SQLite | same container on a single VM (cloud-init) + PostgreSQL in Compose, or a managed Postgres instance |
| lab/runtime secrets | provider secret manager, fetched at boot by an instance role; never in user-data |
| loopback binding | private subnet, no public IP; access via SSM/VPN from `admin_cidr` |
| zone policy | security groups (default deny; mgmt SG allows 22/443 from `admin_cidr` only) |

**Scoped IAM for the operator running OpenTofu (minimum):** `ec2:*` limited to tagged `project=cloudfortress` resources, `budgets:*` for the
one budget, `iam:PassRole` only for the instance role. No `*:*`.

**Procedure** (none of these were executed):
```bash
cd infrastructure/opentofu/aws && cp terraform.tfvars.example terraform.tfvars   # set admin_cidr, keep deploy_enabled=false
tofu init && tofu validate && tofu plan          # with deploy_enabled=false the plan must show 0 resources
# after explicit approval only:
tofu apply -var deploy_enabled=true
# health: SSM into the instance, curl 127.0.0.1:8000/api/v1/ready
tofu destroy -var deploy_enabled=true             # teardown
```
**Hardening in the template:** IMDSv2 required, encrypted root volume, no public IP, SSH password login disabled via cloud-init, auditd enabled.

**Remaining tasks before real cloud verification:** run `tofu init/validate/plan` on a host that can reach the provider registry (BLOCKED
here); move PostgreSQL credentials into the secret manager; add TLS (ALB or Caddy) and restrict to the VPN; register a Keycloak realm
with the production redirect URIs; run the full evidence pipeline against the hosted instance and classify results `LIVE_CLOUD`.
