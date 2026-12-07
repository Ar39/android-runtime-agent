"""Run the Runtime API on a validated loopback address."""

from __future__ import annotations

import argparse

import uvicorn

from .api.app import create_app
from .config import load_config


def main() -> None:
    parser = argparse.ArgumentParser(description="Android Runtime Engine (loopback only)")
    parser.add_argument("--config", help="Path to Runtime YAML configuration")
    args = parser.parse_args()
    config = load_config(args.config)
    app = create_app(config)
    uvicorn.run(
        app,
        host=config.api.host,
        port=config.api.port,
        timeout_keep_alive=5,
        access_log=True,
    )


if __name__ == "__main__":
    main()
