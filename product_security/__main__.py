"""Loopback-only local demo; generated bearer tokens are printed once on initialization."""
import argparse
from pathlib import Path

import uvicorn

from .app import create_app, initialize

parser = argparse.ArgumentParser()
parser.add_argument("--db", type=Path, default=Path("lab/runtime/product.sqlite"))
parser.add_argument("--port", type=int, default=8011)
args = parser.parse_args()
for user, token in initialize(args.db).items():
    print(f"{user}: {token}", flush=True)
uvicorn.run(create_app(args.db), host="127.0.0.1", port=args.port)
