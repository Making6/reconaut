"""JSON reporter — the machine-readable, lossless output format."""

from __future__ import annotations

from reconaut.core.models import ScanResult
from reconaut.reporting import register_reporter
from reconaut.reporting.base import Reporter


@register_reporter("json")
class JsonReporter(Reporter):
    name = "json"
    extension = "json"

    def render(self, result: ScanResult) -> str:
        # pydantic handles datetimes (ISO 8601), sets (-> arrays) and nested models.
        return result.model_dump_json(indent=2)
