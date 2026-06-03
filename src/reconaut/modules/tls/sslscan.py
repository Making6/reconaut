"""Full TLS protocol/cipher enumeration via sslscan (adapter-backed).

When sslscan is installed it supersedes the native TLS inspector, adding complete
protocol and cipher-suite enumeration.
"""

from __future__ import annotations

from urllib.parse import urlparse

from reconaut.adapters.sslscan import SslscanAdapter, SslscanResult
from reconaut.core.context import ScanContext
from reconaut.core.models import (
    Certificate,
    Cipher,
    Finding,
    PortState,
    Severity,
    TargetType,
    TLSInfo,
)
from reconaut.core.phases import Phase
from reconaut.core.registry import register
from reconaut.modules.base import Module

MAX_ENDPOINTS = 50
_WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"}


@register
class SslscanModule(Module):
    name = "sslscan"
    phase = Phase.TLS
    tool_name = "sslscan"
    required_tool = "sslscan"
    description = "Full TLS protocol and cipher-suite enumeration with sslscan."

    def _endpoints(self, ctx: ScanContext) -> list[str]:
        endpoints: set[str] = set()
        for asset in ctx.result.web_assets.values():
            if asset.url.startswith("https://"):
                host = urlparse(asset.url).hostname
                if host:
                    endpoints.add(host)
        for host_entry in ctx.result.hosts.values():
            if any(p.number == 443 and p.state is PortState.OPEN for p in host_entry.ports):
                endpoints.update(host_entry.hostnames or {host_entry.ip})
        if ctx.target.type in (TargetType.DOMAIN, TargetType.URL):
            endpoints.add(ctx.target.host)
        return sorted(endpoints)

    async def run(self, ctx: ScanContext) -> int:
        endpoints = self._endpoints(ctx)[:MAX_ENDPOINTS]
        if not endpoints:
            return 0
        adapter = SslscanAdapter(timeout=ctx.config.tool_timeout)
        count = 0
        for host in endpoints:
            result = await adapter.scan(host, 443)
            if result is None:
                continue
            info = TLSInfo(
                host=host,
                port=443,
                sources={self.name},
                protocols=result.protocols,
                ciphers=[
                    Cipher(protocol=c.protocol, name=c.name, bits=c.bits) for c in result.ciphers
                ],
                certificate=Certificate(
                    subject=result.subject,
                    issuer=result.issuer,
                    signature_algorithm=result.signature_algorithm,
                    key_type=result.key_type,
                    key_bits=result.key_bits,
                ),
            )
            self._flag_weaknesses(ctx, host, result, info)
            ctx.add_tls(info)
            count += 1
        self.log.info("sslscan: %d endpoints", count)
        return count

    def _flag_weaknesses(
        self, ctx: ScanContext, host: str, result: SslscanResult, info: TLSInfo
    ) -> None:
        for protocol, enabled in result.protocols.items():
            if enabled and protocol in _WEAK_PROTOCOLS:
                info.weaknesses.append(f"weak protocol {protocol}")
                ctx.add_finding(
                    Finding(
                        title=f"Weak TLS protocol {protocol} on {host}",
                        severity=Severity.MEDIUM,
                        location=f"{host}:443",
                        module=self.name,
                    )
                )
        if result.key_type == "RSA" and result.key_bits and result.key_bits < 2048:
            info.weaknesses.append(f"weak RSA key {result.key_bits}-bit")
            ctx.add_finding(
                Finding(
                    title=f"Weak RSA key ({result.key_bits}-bit) on {host}",
                    severity=Severity.MEDIUM,
                    location=f"{host}:443",
                    module=self.name,
                )
            )
