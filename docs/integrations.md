# Integration guide

Authoritative status for every requested tool is `integrations/manifest.yaml` (also served at `GET /api/v1/integrations` and shown in the UI).
Classification: **LIVE_LOCAL** executed here · **SIMULATED** simulator provider · **CONTRACT_TESTED** adapter tested with fixtures ·
**NOT_RUN** artifact exists, unexecuted · **BLOCKED** attempted, environment prevented it · **DEFERRED** not implemented · **ALTERNATIVE** replaced.

## Adapter contract (all integrations)
| aspect | rule |
|---|---|
| transport | HTTPS (or file import) to an allowlisted lab host; scope guard applied to every target and every resolved IP |
| operations | read-only by default; writes only through the orchestrator for an approved plan |
| authentication | service identity (`service` role) with least privilege; credentials injected via env/secret file, never in repo |
| validation | strict parsers (size caps, schema/enum checks, defusedxml) — malformed input is rejected, never partially trusted |
| timeouts / retry | 2 s default connector timeout; transient errors retried ≤3 times with backoff; then fail without state change |
| errors | adapter failure ⇒ affected controls `unknown`, never `pass` |
| cleanup | adapters hold no state outside their lab directory; `make teardown` removes runtime data |
| evidence | every import/assessment writes a hashed evidence record with its source class |

## Per-capability notes
* **Identity — Keycloak (CONTRACT_TESTED).** `OIDCVerifier` checks RS256/ES256 signature via JWKS, issuer, audience, expiry; roles from
  `realm_access.roles`, departments from a mapped claim. Realm export `infrastructure/compose/keycloak/realm-cloudfortress.json` defines
  six roles, five department groups, PKCE UI client with audience + department mappers, TOTP default action, brute-force protection.
  To validate live: `make local-up`, create users, set `CF_AUTH_MODE=oidc`, run `pytest backend/tests/test_auth.py` plus a login through the UI.
  FreeIPA / Samba AD / JumpServer / Headscale: DEFERRED.
* **Network — nftables (CONTRACT_TESTED) / OPNsense (SIMULATED).** `integrations/nft.py` renders the zone policy to
  `infrastructure/optional-tools/nftables/cf_lab.nft` (default-drop forward chain). Validate inside a lab VM with `nft -c -f`. Never applied to the host.
* **Endpoints — Wazuh/osquery (SIMULATED).** Heartbeat, packages, listeners, local admins and auditd are simulator observations. A live
  adapter would map Wazuh `GET /agents` (status, lastKeepAlive) and osquery `listening_ports`/`deb_packages` to the same fields.
* **Network monitoring — Suricata (SIMULATED), Zeek/tshark (DEFERRED).** Events enter through the normalized envelope at `POST /api/v1/events`.
* **Assets — NetBox authoritative, GLPI reconciled (CONTRACT_TESTED).** GLPI rows carrying `netbox_ref` merge into the NetBox record;
  same-name records merge with alias tracking; duplicates and invalid rows are rejected with reasons.
* **Vulnerability — Greenbone/Nuclei (CONTRACT_TESTED).** Parsers tested on fixtures in `lab/fixtures/`. The simulator's scanner emits the
  same Greenbone XML subset, so the ingestion path is identical. Hosts outside the lab allowlist are rejected per item.
* **Hardening — Ansible (LIVE_LOCAL for the lab-local playbook).** `playbooks/lab-file-permissions.yml` was executed for real against a
  temporary lab directory: check+diff, apply, idempotent re-check (`changed=0`), and the unsafe-root guard. `playbooks/hardening.yml`
  passed `--syntax-check` only. OpenSCAP/Lynis: DEFERRED.
* **Secrets — OpenBao → LocalSecretStore (ALTERNATIVE, LIVE_LOCAL).** Fernet-encrypted versioned KV; rotation keeps the previous version
  for rollback; evidence records only a 12-hex fingerprint. Migration: implement the same `ensure/new_version/fingerprint` methods over
  OpenBao KV v2 (`/v1/kv/data/<path>`), with an AppRole scoped to the rotated paths.
* **Certificates — step-ca → LocalPKI (ALTERNATIVE, LIVE_LOCAL) + OpenSSL (LIVE_LOCAL).** Lab root CA (P-256), 90-day leaves, renewal
  verifies the chain from the file; `openssl verify -CAfile` independently confirmed an issued certificate in the test suite.
* **Data protection — OpenDLP → canary scanner (ALTERNATIVE, LIVE_LOCAL).** Bounded (2000 files, 1 MB each, no symlinks) scan for
  synthetic `CFCANARY-` tokens. YARA: DEFERRED.
* **Backup — Restic/Borg → LocalBackup (ALTERNATIVE, LIVE_LOCAL).** Encrypted tar + manifest (SHA-256 + record count); restore always into
  an isolated staging directory and only promoted after verification.
* **Metrics — Prometheus/Grafana (NOT_RUN).** `/api/v1/metrics` exposition is real (tested); scrape config and dashboard are provided.
* **Compliance — CISO Assistant (NOT_RUN).** `scripts/export_compliance.py` writes CSV/JSON with control → NIST CSF 2.0 / 800-53r5 IDs.
* **Tracking — DefectDojo (DEFERRED).** The control plane implements the finding lifecycle natively.
* **Authorized exploitation — Metasploit/sqlmap (DEFERRED by design).** No exploitation capability is provided.
