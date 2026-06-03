"""Subdomain enumeration from Certificate Transparency logs (native, passive)."""

from __future__ import annotations

from reconaut.core.context import ScanContext
from reconaut.core.models import TargetType
from reconaut.core.phases import Phase
from reconaut.core.registry import register
from reconaut.modules.base import Module
from reconaut.native import crtsh, http


@register
class CrtShModule(Module):
    name = "crtsh-subdomains"
    phase = Phase.PASSIVE_OSINT
    description = "Subdomains from Certificate Transparency logs (crt.sh)."

    def applicable(self, ctx: ScanContext) -> bool:
        return ctx.target.type in (TargetType.DOMAIN, TargetType.URL)

    async def run(self, ctx: ScanContext) -> int:
        async with http.make_client(ctx.config.http_timeout) as client:
            names = await crtsh.fetch_subdomains(client, ctx.target.host)
        for name in names:
            ctx.add_subdomain(name, source=self.name)
        self.log.info("crt.sh: %d subdomains for %s", len(names), ctx.target.host)
        return len(names)
