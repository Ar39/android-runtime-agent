"""Run the Runtime API on a validated loopback address."""

from __future__ import annotations

import argparse
import logging

import uvicorn

from .active.operator import TrustedOperatorConsole
from .api.app import create_app
from .config import load_config
from .errors import RuntimeEngineError

logger = logging.getLogger(__name__)


def main() -> None:
    parser = argparse.ArgumentParser(description="Android Runtime Engine (loopback only)")
    parser.add_argument("--config", help="Path to Runtime YAML configuration")
    args = parser.parse_args()
    config = load_config(args.config)
    app = create_app(config)
    console: TrustedOperatorConsole | None = None
    try:
        console = TrustedOperatorConsole.from_controlling_tty(app.state.service.active_validation.store)
        console.start()
    except (RuntimeEngineError, RuntimeError, OSError) as exc:
        if console is not None:
            try:
                console.close()
            except (RuntimeEngineError, OSError):
                pass
            console = None
        detail = exc.detail.error_message if isinstance(exc, RuntimeEngineError) else "console initialization failed"
        logger.warning("Trusted Operator approval disabled (%s): %s", type(exc).__name__, detail)
    try:
        uvicorn.run(
            app,
            host=config.api.host,
            port=config.api.port,
            timeout_keep_alive=5,
            access_log=True,
        )
    finally:
        if console is not None:
            console.close()


if __name__ == "__main__":
    main()
