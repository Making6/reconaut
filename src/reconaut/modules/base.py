"""Base class shared by all reconnaissance modules."""

from __future__ import annotations

from abc import ABC, abstractmethod

from reconaut.config import ReconConfig
from reconaut.core.context import ScanContext
from reconaut.core.phases import Phase, is_active
from reconaut.utils.logging import get_logger
from reconaut.utils.tools import is_available


class Module(ABC):
    """A single reconnaissance step.

    A module reads from and writes to the shared :class:`ScanContext`. It declares
    the :class:`Phase` it belongs to and, optionally, the external tool it drives.

    Tool relationships drive graceful degradation/upgrade:

    * ``required_tool`` — an adapter module is disabled unless this tool is installed.
    * ``superseded_by`` — a native module steps aside when a better external tool is
      present, so exactly one implementation of a capability runs.
    """

    #: Unique, stable identifier shown in reports and ``list-modules``.
    name: str = "module"
    #: Pipeline phase this module contributes to.
    phase: Phase = Phase.PASSIVE_OSINT
    #: External tool this module drives, if any (shown in ``list-modules``).
    tool_name: str | None = None
    #: If set, the module is disabled unless this tool is installed.
    required_tool: str | None = None
    #: Tools whose presence makes this (native) module redundant.
    superseded_by: tuple[str, ...] = ()
    #: One-line description for ``list-modules``.
    description: str = ""

    def __init__(self) -> None:
        self.log = get_logger(f"module.{self.name}")

    @property
    def is_active(self) -> bool:
        """Whether this module makes direct contact with the target."""
        return is_active(self.phase)

    def is_enabled(self, config: ReconConfig) -> bool:
        """Whether this module should be considered for the run at all."""
        if not config.phase_enabled(self.phase):
            return False
        if self.phase is Phase.VULN and not config.enable_vuln:
            return False
        if self.required_tool is not None and not is_available(self.required_tool):
            return False
        return not (self.superseded_by and any(is_available(t) for t in self.superseded_by))

    def applicable(self, ctx: ScanContext) -> bool:
        """Per-run gate evaluated just before execution (e.g. inputs available)."""
        return True

    @abstractmethod
    async def run(self, ctx: ScanContext) -> int:
        """Perform the recon step, enriching ``ctx``; return how many items it found."""
        raise NotImplementedError
