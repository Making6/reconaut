"""Async subprocess helper shared by every tool adapter.

Commands are always passed as an argument list (never a shell string), with a
timeout and captured output. Failures are returned as data, not exceptions, so
callers can decide how to degrade.
"""

from __future__ import annotations

import asyncio
import shutil
from dataclasses import dataclass
from datetime import UTC, datetime

from reconaut.utils.logging import get_logger

_log = get_logger("process")


@dataclass
class ProcessResult:
    """Outcome of running an external command."""

    args: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration_s: float
    timed_out: bool = False
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and not self.timed_out and self.returncode == 0


async def run_command(
    args: list[str],
    *,
    timeout: float | None = None,
    input_data: str | None = None,
    cwd: str | None = None,
) -> ProcessResult:
    """Run ``args`` asynchronously and capture its output.

    Resolves the executable on ``PATH`` first; a missing binary yields a result
    with ``error`` set rather than raising. On timeout the process is killed and
    ``timed_out`` is ``True``.
    """
    start = datetime.now(UTC)

    def _elapsed() -> float:
        return (datetime.now(UTC) - start).total_seconds()

    resolved = shutil.which(args[0])
    if resolved is None:
        return ProcessResult(
            args,
            returncode=127,
            stdout="",
            stderr="",
            duration_s=0.0,
            error=f"executable not found: {args[0]}",
        )

    _log.debug("exec: %s", " ".join(args))
    try:
        proc = await asyncio.create_subprocess_exec(
            resolved,
            *args[1:],
            stdin=asyncio.subprocess.PIPE if input_data is not None else None,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=cwd,
        )
    except OSError as exc:
        return ProcessResult(
            args, returncode=126, stdout="", stderr="", duration_s=_elapsed(), error=str(exc)
        )

    payload = input_data.encode() if input_data is not None else None
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(payload), timeout=timeout)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        return ProcessResult(
            args,
            returncode=-1,
            stdout="",
            stderr="",
            duration_s=_elapsed(),
            timed_out=True,
            error=f"timed out after {timeout}s",
        )

    return ProcessResult(
        args=args,
        returncode=proc.returncode if proc.returncode is not None else -1,
        stdout=stdout_b.decode(errors="replace"),
        stderr=stderr_b.decode(errors="replace"),
        duration_s=_elapsed(),
    )
