# Deployment profiles

| profile | command | prerequisites | status here |
|---|---|---|---|
| simulation | `make bootstrap && make sim-up` | Python ≥3.11 | **executed** (tests, scenarios, demo, UI, measurements) |
| local-core | `cp .env.example .env` (set secrets) → `make local-up` | Docker + Compose v2, ~3 GiB RAM | NOT_RUN (no container runtime) |
| local-extended | `docker compose --profile local-extended up -d`; Wazuh/Greenbone on separate x86_64 Linux VMs per vendor docs | 8+ GiB RAM | NOT_RUN |
| cloud-ready | see `cloud-migration.md` | OpenTofu, cloud account, explicit approval | fmt-checked; validate BLOCKED; never applied |

Apple Silicon: simulation runs natively. For local-core use arm64 images (all four Compose images publish arm64 tags); run Greenbone/Wazuh
manager in an x86_64 VM or on a remote x86 host. No Windows/AD capability is claimed on any architecture.
Before first local-core run: pin image digests (`docker buildx imagetools inspect <tag>`), create `.secrets/metrics_token`, and put TLS in
front of port 8000 if it will be reachable beyond loopback.
