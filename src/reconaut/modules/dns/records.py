"""Enumerate the apex domain's DNS records (native)."""

from __future__ import annotations

from reconaut.core.context import ScanContext
from reconaut.core.models import TargetType
from reconaut.core.phases import Phase
from reconaut.core.registry import register
from reconaut.modules.base import Module
from reconaut.native import dns


@register
class DnsRecordsModule(Module):
    name = "dns-records"
    phase = Phase.DNS
    description = "Enumerate DNS records (A, AAAA, MX, NS, TXT, SOA, CNAME) for the apex domain."

    def applicable(self, ctx: ScanContext) -> bool:
        return ctx.target.type in (TargetType.DOMAIN, TargetType.URL)

    async def run(self, ctx: ScanContext) -> int:
        records = await dns.resolve_records(ctx.target.host, ctx.config.dns_resolvers)
        for record_type, value in records:
            ctx.add_dns_record(record_type, value)
        self.log.info("DNS records: %d for %s", len(records), ctx.target.host)
        return len(records)
