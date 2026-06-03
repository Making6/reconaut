"""HTML reporter — a polished, self-contained single-page report."""

from __future__ import annotations

from typing import Any

from jinja2 import Environment, select_autoescape

from reconaut import __version__
from reconaut.core.models import ScanResult, Severity
from reconaut.reporting import register_reporter
from reconaut.reporting._html_template import HTML_TEMPLATE
from reconaut.reporting.base import Reporter

_SEV_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}
_SEV_COLORS = {
    "critical": "#b91c1c",
    "high": "#dc2626",
    "medium": "#d97706",
    "low": "#2563eb",
    "info": "#475569",
}

_ENV = Environment(autoescape=select_autoescape(["html", "xml"]))
_TEMPLATE = _ENV.from_string(HTML_TEMPLATE)


@register_reporter("html")
class HtmlReporter(Reporter):
    name = "html"
    extension = "html"

    def render(self, result: ScanResult) -> str:
        findings = sorted(result.findings, key=lambda f: _SEV_ORDER.get(f.severity, 9))
        total_ports = sum(len(host.ports) for host in result.hosts.values())
        tls_view: list[dict[str, Any]] = [
            {"info": tls, "enabled": sorted(p for p, on in tls.protocols.items() if on)}
            for tls in result.tls
        ]
        return _TEMPLATE.render(
            r=result,
            findings=findings,
            total_ports=total_ports,
            tls_view=tls_view,
            sev_colors=_SEV_COLORS,
            url_list=list(result.urls.values())[:200],
            urls_total=len(result.urls),
            version=__version__,
            generated=result.finished_at or result.started_at,
        )
