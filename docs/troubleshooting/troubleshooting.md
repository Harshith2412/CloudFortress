# Troubleshooting

| symptom | cause / fix |
|---|---|
| `ValueError: simulation login mode is only permitted in the simulation profile` | Intended fail-closed check. Use `CF_PROFILE=simulation` or configure `CF_AUTH_MODE=oidc` with issuer + JWKS URL. |
| 401 on every call after restart | Tokens are signed with `lab/runtime/.sim_signing_key`; deleting it invalidates tokens. Log in again. |
| 404 for an object you can list elsewhere | Object is outside your department scope (by design no 403 to avoid existence leaks). |
| 409 "no valid approval for current plan version" | Plan was revised after approval; approve the new version/hash. |
| 409 "plan stale: target changed since approval" | Target state changed after approval; create a new plan. |
| 409 "another change for this target is in progress" | A queued/running job holds the target lock; run `POST /worker/run` or inspect the job. |
| controls show `unknown` | Observation source unavailable (e.g. `wazuh_unavailable` fault) or evaluator error — check the reason column. |
| 429 on login | 10 attempts/minute per client; wait 60 s. |
| `make ui-check` prints BLOCKED | Needs Node, Puppeteer and a Chromium/headless-shell binary; set `CHROME_PATH` and `PUPPETEER_PATH`. |
| `make local-up` fails | Docker not installed or `.env` missing; see `docs/deployment/profiles.md`. |
