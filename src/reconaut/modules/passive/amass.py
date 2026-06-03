"""Passive subdomain discovery via OWASP amass (adapter-backed)."""

from __future__ import annotations

from reconaut.adapters.amass import AmassAdapter
from reconaut.core.context import ScanContext
from reconaut.core.models import TargetType
from reconaut.core.phases import Phase
from reconaut.core.registry import register
from reconaut.modules.base import Module


@register
class AmassModule(Module):
    name = "amass"
    phase = Phase.PASSIVE_OSINT
    tool_name = "amass"
    required_tool = "amass"
    description = "In-depth passive subdomain discovery with OWASP amass."

    def applicable(self, ctx: ScanContext) -> bool:
        return ctx.target.type in (TargetType.DOMAIN, TargetType.URL)

    async def run(self, ctx: ScanContext) -> int:
        hosts = await AmassAdapter(timeout=ctx.config.tool_timeout).enumerate(ctx.target.host)
        for host in hosts:
            ctx.add_subdomain(host, source=self.name)
        self.log.info("amass: %d subdomains", len(hosts))
        return len(hosts)
