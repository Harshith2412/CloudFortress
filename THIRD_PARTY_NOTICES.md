# Third-party notices

Python dependencies are **not vendored**; they are installed from PyPI via `requirements.lock`. The licence column below was
read from each installed package's own metadata in the build environment (not independently reviewed). External tools listed
in `integrations/manifest.yaml` (Keycloak, Wazuh, Greenbone, etc.) are not distributed with this project; their licences were
not verified in this session and must be confirmed before use.

| package | installed version | licence (package metadata) |
|---|---|---|
| fastapi | 0.168.4 | MIT |
| starlette | 1.11.2 | BSD-3-Clause |
| uvicorn | 0.58.0 | BSD-3-Clause |
| SQLAlchemy | 2.0.36 | MIT |
| pydantic | 2.10.3 | MIT |
| pydantic-settings | 2.6.1 | MIT |
| alembic | 1.14.0 | MIT |
| httpx | 0.29.0 | BSD-3-Clause |
| PyJWT | 2.15.1 | MIT |
| PyYAML | 6.0.2 | MIT |
| defusedxml | 0.7.1 | PSFL |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause |
| pytest | 9.2.0 | MIT |
| pytest-cov | 7.1.0 | MIT |
| ruff | 0.8.4 | MIT |
| ansible-core | 2.17.7 | GPLv3+ |

Browser UI: no third-party JavaScript. Headless browser checks used locally installed Puppeteer/Chromium (not distributed).
