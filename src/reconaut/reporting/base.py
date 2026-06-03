"""Reporter base class."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from reconaut.core.models import ScanResult


class Reporter(ABC):
    """Render a :class:`ScanResult` into a single output document."""

    #: Format key used with ``--format`` (e.g. ``"json"``).
    name: str = ""
    #: File extension for written reports (without the dot).
    extension: str = "txt"

    @abstractmethod
    def render(self, result: ScanResult) -> str:
        """Return the full report as a string."""
        raise NotImplementedError

    def write(self, result: ScanResult, path: Path) -> Path:
        """Render and write the report to ``path`` (UTF-8). Returns the path."""
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.render(result), encoding="utf-8")
        return path
