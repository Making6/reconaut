"""Logging configuration built on Rich.

Logs go to *stderr* so that machine-readable output (e.g. JSON) written to *stdout*
stays clean and pipeable. Verbosity is controlled by the number of ``-v`` flags.
"""

from __future__ import annotations

import logging

from rich.console import Console
from rich.logging import RichHandler

# A single shared stderr console for log records and progress UI.
console: Console = Console(stderr=True)

_LEVELS = {0: logging.WARNING, 1: logging.INFO, 2: logging.DEBUG}


def setup_logging(verbosity: int = 0) -> None:
    """Configure the root logger with a Rich handler.

    Args:
        verbosity: ``0`` = warnings only, ``1`` = info, ``2+`` = debug.
    """
    level = _LEVELS.get(verbosity, logging.DEBUG)
    handler = RichHandler(
        console=console,
        rich_tracebacks=True,
        show_path=verbosity >= 2,
        show_time=verbosity >= 1,
        markup=True,
        omit_repeated_times=False,
    )
    logging.basicConfig(level=level, format="%(message)s", datefmt="[%X]", handlers=[handler])
    # Tame noisy third-party loggers unless we are debugging.
    if verbosity < 2:
        for noisy in ("httpx", "httpcore", "asyncio", "urllib3"):
            logging.getLogger(noisy).setLevel(logging.WARNING)


def get_logger(name: str) -> logging.Logger:
    """Return a namespaced logger (``reconaut.<name>``)."""
    return logging.getLogger(f"reconaut.{name}")
