"""Template-based vulnerability scanning via nuclei (adapter-backed, opt-in)."""

from __future__ import annotations

from reconaut.adapters.nuclei import NucleiAdapter
from reconaut.core.context import ScanContext
from reconaut.core.models import Finding, Severity
from reconaut.core.phases import Phase
from reconaut.core.registry import register
from reconaut.modules.base import Module

_SEVERITY = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


@register
class NucleiModule(Module):
    name = "nuclei"
    phase = Phase.VULN
    tool_name = "nuclei"
    required_tool = "nuclei"
    description = "Template-based vulnerability and exposure scanning with nuclei."

    def _targets(self, ctx: ScanContext) -> list[str]:
        if ctx.result.web_assets:
            return list(ctx.result.web_assets)
        if ctx.target.url:
            return [ctx.target.url]
        return [f"https://{ctx.target.host}", f"http://{ctx.target.host}"]

    async def run(self, ctx: ScanContext) -> int:
        findings = await NucleiAdapter(timeout=ctx.config.tool_timeout).scan(self._targets(ctx))
        for finding in findings:
            ctx.add_finding(
                Finding(
                    title=finding.name,
                    severity=_SEVERITY.get(finding.severity, Severity.INFO),
                    location=finding.matched_at or None,
                    module=self.name,
                    description=f"nuclei template: {finding.template_id}"
                    if finding.template_id
                    else None,
                )
            )
        self.log.info("nuclei: %d findings", len(findings))
        return len(findings)
