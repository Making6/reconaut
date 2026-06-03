"""Subdomain enumeration via the subfinder tool (adapter-backed)."""

from __future__ import annotations

from reconaut.adapters.subfinder import SubfinderAdapter
from reconaut.core.context import ScanContext
from reconaut.core.models import TargetType
from reconaut.core.phases import Phase
from reconaut.core.registry import register
from reconaut.modules.base import Module


@register
class SubfinderModule(Module):
    name = "subfinder"
    phase = Phase.PASSIVE_OSINT
    tool_name = "subfinder"
    required_tool = "subfinder"
    description = "Passive subdomain enumeration with subfinder (dozens of OSINT sources)."

    def applicable(self, ctx: ScanContext) -> bool:
        return ctx.target.type in (TargetType.DOMAIN, TargetType.URL)

    async def run(self, ctx: ScanContext) -> int:
        adapter = SubfinderAdapter(timeout=ctx.config.tool_timeout)
        hosts = await adapter.enumerate(ctx.target.host)
        for host in hosts:
            ctx.add_subdomain(host, source=self.name)
        self.log.info("subfinder: %d subdomains", len(hosts))
        return len(hosts)
