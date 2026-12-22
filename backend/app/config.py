"""Typed configuration. Fails closed: simulation login is only allowed in the simulation profile."""
from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

Profile = Literal["simulation", "local-core", "local-extended", "cloud-ready"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CF_", env_file=".env", extra="ignore")

    profile: Profile = "simulation"
    database_url: str = "sqlite:///./cloudfortress.db"
    # auth_mode "sim" = locally signed HS256 tokens for the simulation profile only.
    # auth_mode "oidc" = RS256 tokens verified against an issuer JWKS (Keycloak in local-core).
    auth_mode: Literal["sim", "oidc"] = "sim"
    sim_signing_key: str = Field(default="", repr=False)
    oidc_issuer: str = ""
    oidc_audience: str = "cloudfortress-api"
    oidc_jwks_url: str = ""
    token_ttl_seconds: int = 3600
    plan_ttl_seconds: int = 3600
    job_max_attempts: int = 3
    connector_timeout_seconds: float = 2.0
    rate_limit_per_minute: int = 300
    cors_origins: list[str] = ["http://127.0.0.1:8000"]
    evidence_dir: str = "./evidence/store"
    lab_runtime_dir: str = "./lab/runtime"
    sim_seed: int = 1337
    debug_errors: bool = False

    @model_validator(mode="after")
    def _fail_closed(self) -> Settings:
        if self.auth_mode == "sim" and self.profile != "simulation":
            raise ValueError("simulation login mode is only permitted in the simulation profile")
        if self.auth_mode == "oidc" and not (self.oidc_issuer and self.oidc_jwks_url):
            raise ValueError("oidc mode requires CF_OIDC_ISSUER and CF_OIDC_JWKS_URL")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
