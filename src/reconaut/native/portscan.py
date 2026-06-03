"""A lightweight pure-Python async TCP connect scanner.

This is the native fallback for the port-scan phase. It performs full TCP connects
(no raw sockets, so no privileges needed) and is intentionally simple; the nmap /
naabu adapters provide faster, deeper scanning and service detection when present.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Iterable

from reconaut.utils.logging import get_logger

_log = get_logger("native.portscan")


async def _is_open(host: str, port: int, timeout: float) -> bool:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
    except (OSError, TimeoutError):
        return False
    writer.close()
    with contextlib.suppress(OSError):
        await writer.wait_closed()
    return True


async def scan(
    host: str,
    ports: Iterable[int],
    *,
    timeout: float = 2.0,
    concurrency: int = 200,
) -> list[int]:
    """Return the sorted list of open TCP ports on ``host``."""
    semaphore = asyncio.Semaphore(concurrency)

    async def check(port: int) -> int | None:
        async with semaphore:
            return port if await _is_open(host, port, timeout) else None

    results = await asyncio.gather(*(check(port) for port in ports))
    return sorted(port for port in results if port is not None)
