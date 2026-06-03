"""Domain registration intelligence via RDAP (native, passive)."""

from __future__ import annotations

from reconaut.core.context import ScanContext
from reconaut.core.models import TargetType
from reconaut.core.phases import Phase
from reconaut.core.registry import register
from reconaut.modules.base import Module
from reconaut.native import http, rdap


@register
class RdapModule(Module):
    name = "rdap-whois"
    phase = Phase.PASSIVE_OSINT
    description = "Domain registration data (registrar, dates, nameservers) via RDAP."

    def applicable(self, ctx: ScanContext) -> bool:
        return ctx.target.type in (TargetType.DOMAIN, TargetType.URL)

    async def run(self, ctx: ScanContext) -> int:
        async with http.make_client(ctx.config.http_timeout) as client:
            data = await rdap.lookup(client, ctx.target.host)
        if not data:
            self.log.info("No RDAP record for %s", ctx.target.host)
            return 0
        summary = rdap.summarize(data)
        for key, value in summary.items():
            ctx.set_registration(key, value)
        nameservers = summary.get("nameservers")
        if nameservers:
            for ns in nameservers.split(", "):
                ctx.add_dns_record("NS", ns)
        self.log.info("RDAP: %d fields for %s", len(summary), ctx.target.host)
        return len(summary)
