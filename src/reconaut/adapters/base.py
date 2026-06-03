"""Base class for external-tool adapters."""

from __future__ import annotations

import shutil

from reconaut.adapters.process import ProcessResult, run_command
from reconaut.utils.logging import get_logger


class ToolAdapter:
    """Common plumbing for wrapping an external CLI tool.

    Subclasses set :attr:`binary` and implement their own ``run``/``parse`` methods
    using :meth:`exec`. Availability is resolved from ``PATH`` so modules can decide
    whether to use the adapter or fall back to a native implementation.
    """

    #: Name of the executable as found on ``PATH`` (e.g. ``"nmap"``).
    binary: str = ""

    def __init__(self, timeout: float | None = 300.0) -> None:
        self.timeout = timeout
        self.log = get_logger(f"adapter.{self.binary or self.__class__.__name__}")

    @property
    def available(self) -> bool:
        """Whether the backing binary is installed and on ``PATH``."""
        return bool(self.binary) and shutil.which(self.binary) is not None

    async def exec(self, args: list[str], *, input_data: str | None = None) -> ProcessResult:
        """Run the tool with ``args`` (excluding the binary name) and return the result."""
        result = await run_command(
            [self.binary, *args], timeout=self.timeout, input_data=input_data
        )
        if not result.ok and not result.timed_out:
            self.log.debug("%s exited %s: %s", self.binary, result.returncode, result.stderr[:200])
        return result
