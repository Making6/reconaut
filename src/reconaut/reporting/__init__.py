"""Reporters: render an aggregated :class:`ScanResult` into output formats.

Formats register themselves under a short key (``json``, ``md``, ``html``) so the
CLI can resolve ``--format`` values to reporter instances.
"""

from __future__ import annotations

from collections.abc import Callable

from reconaut.reporting.base import Reporter

_REPORTERS: dict[str, type[Reporter]] = {}


def register_reporter(fmt: str) -> Callable[[type[Reporter]], type[Reporter]]:
    """Register a :class:`Reporter` subclass under format key ``fmt``."""

    def decorator(cls: type[Reporter]) -> type[Reporter]:
        _REPORTERS[fmt] = cls
        return cls

    return decorator


def get_reporter(fmt: str) -> Reporter | None:
    """Return a reporter instance for ``fmt``, or ``None`` if unknown/unavailable."""
    cls = _REPORTERS.get(fmt)
    return cls() if cls is not None else None


def available_formats() -> list[str]:
    return sorted(_REPORTERS)


# Import built-in reporters so they self-register.
from reconaut.reporting import html_reporter as _html  # noqa: E402,F401
from reconaut.reporting import json_reporter as _json  # noqa: E402,F401
from reconaut.reporting import markdown_reporter as _md  # noqa: E402,F401
