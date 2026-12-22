"""ASGI entrypoint: `uvicorn app.main:app` (configuration via CF_* environment variables)."""
from .api.app import create_app

app = create_app()
