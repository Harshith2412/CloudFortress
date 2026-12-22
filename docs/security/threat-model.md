# Threat model (STRIDE)

**Scope.** The CloudFortress control plane (API, UI, CLI, orchestrator, evidence/audit store, lab backends) in the simulation and
local-core profiles. The simulated enterprise is the *subject* of assessment, not an attack surface of this model.

**Assets protected.** Approval integrity (who approved which exact change), the ability to change lab infrastructure, lab secrets and
private keys, evidence and audit integrity, the correctness of control results (no false "pass"), and the confinement of assessment
activity to the lab.

**Trust assumptions.** The host OS and Python runtime are trusted; the DB administrator is trusted not to rewrite the full audit chain;
the IdP (Keycloak) is trusted to authenticate users; scanner reports, imported inventories, events and every HTTP request body are
**untrusted**.

**Attack surface.** HTTP API (51 paths, OpenAPI in `docs/api/openapi.json`), browser UI, CLI (via API), report/inventory/event ingestion,
lab fault/hook endpoints (simulation + admin only), files under the lab runtime and evidence directories, outbound assessment targets.

| # | STRIDE | Threat | Mitigation | Verifying test(s) | Residual risk |
|---|---|---|---|---|---|
| T1 | Spoofing | Forged/expired/wrong-audience token | Signature, iss, aud, exp/nbf/iat required; alg allowlist | `test_auth.py::test_expired_token_rejected`, `test_wrong_audience_rejected`, `test_tampered_signature_rejected`, `test_alg_none_rejected`, `test_oidc_invalid_claims`, `test_oidc_wrong_key_and_hs256_confusion` | OIDC verified only against locally generated keys |
| T2 | Spoofing | Simulation login used in a real deployment | Settings refuse `auth_mode=sim` outside `simulation`; login route 404s in OIDC mode | `test_sim_mode_fails_closed_outside_simulation`, `test_oidc_profile_fails_closed` | — |
| T3 | Spoofing | Password guessing | scrypt hashes, constant-work check, 10/min login limit per client | `test_password_hash_roundtrip`, `test_login_rate_limited` | in-memory limiter is per-process |
| T4 | Tampering | Change plan after approval | Approval bound to version+hash; revision resets to pending; execution revalidates hash vs live state | `test_revised_plan_invalidates_approval`, `test_approval_must_match_hash`, `test_stale_plan_rejected_when_target_changed` | — |
| T5 | Tampering | Edit evidence or audit rows | SHA-256 at write; verify on read; hash-chained audit | `test_evidence_hash_and_tamper_detection`, `test_audit_chain_detects_tampering`, scenario SC-31 | full-chain rewrite by DB admin is undetectable (not immutable storage) |
| T6 | Tampering | Malicious report (XXE, oversized, malformed) | defusedxml with DTD forbidden; pre-check for DTD/ENTITY; size cap; strict schema | `test_xml_entity_rejected`, `test_malformed_reports_rejected`, `test_unsafe_report_import_rejected` | — |
| T7 | Tampering | Path traversal via targets/evidence/share names | target validator rejects `..`; evidence/lab paths confined to their roots | `test_invalid_plan_input_rejected`, `test_evidence_path_traversal_rejected` | — |
| T8 | Repudiation | Actor denies approving/executing | Audit events with actor, correlation ID, plan hash; approvals stored separately | `test_full_lifecycle` (audit verify), demo `15_audit_log.json` | — |
| T9 | Info disclosure | Secrets in evidence/logs/events | key-based + pattern redaction; known secret values scrubbed; SEC-04 scans evidence corpus | `test_redaction_patterns_and_keys`, `test_event_secrets_redacted`, `test_secret_rotation_never_leaks_value`, SC-23 | pattern-based redaction can miss novel formats |
| T10 | Info disclosure | Cross-department object access | department scope on every object; 404 for out-of-scope | `test_cross_department_object_access_denied`, `test_operator_scope_enforced_on_plans`, SC-08 | — |
| T11 | Info disclosure | Stack traces / verbose errors | generic 500 with correlation ID | `test_security_headers_and_no_stack_traces` | — |
| T12 | DoS | Request floods, huge payloads, unbounded pagination | per-client rate limit, body/field length caps, `limit` bounds, 1000-event batch cap | `test_pagination_bounds_validated`, `test_login_rate_limited` | single-process limiter; no reverse proxy in simulation |
| T13 | DoS | Connector hangs | timeouts and bounded retry; locks released on failure | `test_transient_failures_retried_with_bound`, `test_transient_exhaustion_fails_without_change` | — |
| T14 | Elevation | Operator bypasses approval | execute requires valid approval (except pre-approved low-risk in simulation) | `test_operator_cannot_execute_without_approval`, SC-10 | pre-approved list is policy; review it |
| T15 | Elevation | Token claims more roles | token roles intersected with directory roles | `test_token_cannot_escalate_roles` | — |
| T16 | Elevation | Self-approval / approver executes | author≠approver, approver≠executor, requester≠exception approver | `test_separation_of_duties_author_cannot_approve`, `test_approver_cannot_execute`, `test_exception_lifecycle` | — |
| T17 | Elevation | Non-admin uses lab fault endpoints | admin role + simulation profile only | `test_lab_admin_routes_require_admin` | — |
| T18 | SSRF/scope | Scanning public internet, metadata IP, host LAN, DNS rebinding, redirects | exact host allowlist, every resolved IP in lab CIDRs, always-deny ranges, redirect re-validation, per-target rate | `test_scope_rejects`, `test_dns_rebinding_rejected`, `test_redirect_out_of_scope_rejected`, `test_rate_limit_enforced`, SC-30 | no live scanner run here |
| T19 | Integrity of results | Missing data reported as pass | unknown on unavailable source/evaluator error; unknown counted in coverage denominator; missing data never closes findings | `test_unknown_source_never_passes`, `test_evaluator_crash_is_unknown`, SC-32 | — |
| T20 | Command execution | Injection via subprocess | no shell; fixed argv lists; no user input reaches subprocess in the API | static review; bandit gate | — |

Browser: strict CSP (`script-src 'self'`, no inline), `X-Frame-Options: DENY`, nosniff, no-referrer, tokens held in memory only, no cookies
(so no CSRF surface), restrictive CORS (`test_cors_restrictive`). Transport: simulation binds to loopback over HTTP (documented
development exception); local-core expects TLS termination in front of the API before any non-loopback exposure.
