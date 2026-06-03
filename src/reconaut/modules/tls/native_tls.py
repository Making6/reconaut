"""Inspect TLS certificate, protocol and cipher for discovered endpoints (active)."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from urllib.parse import urlparse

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
from reconaut.native import tlsinfo

MAX_ENDPOINTS = 50
_WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


@register
class NativeTlsModule(Module):
    name = "tls-inspect"
    phase = Phase.TLS
    superseded_by = ("sslscan", "sslyze")
    description = "Inspect the TLS certificate, protocol and cipher of HTTPS endpoints (native)."

    def _endpoints(self, ctx: ScanContext) -> set[str]:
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
        return endpoints

    async def run(self, ctx: ScanContext) -> int:
        endpoints = sorted(self._endpoints(ctx))[:MAX_ENDPOINTS]
        if not endpoints:
            return 0
        semaphore = asyncio.Semaphore(ctx.config.concurrency)

        async def inspect_one(host: str) -> None:
            async with semaphore:
                handshake = await tlsinfo.inspect(host, 443, timeout=ctx.config.http_timeout)
            if handshake.error:
                self.log.debug("TLS %s: %s", host, handshake.error)
                return
            info = TLSInfo(
                host=host,
                port=443,
                sources={self.name},
                certificate=Certificate(
                    subject=handshake.subject,
                    issuer=handshake.issuer,
                    sans=handshake.sans,
                    not_before=handshake.not_before,
                    not_after=handshake.not_after,
                    serial=handshake.serial,
                    signature_algorithm=handshake.signature_algorithm,
                    key_type=handshake.key_type,
                    key_bits=handshake.key_bits,
                ),
                protocols={handshake.protocol: True} if handshake.protocol else {},
            )
            if handshake.cipher:
                info.ciphers.append(
                    Cipher(
                        protocol=handshake.protocol or "",
                        name=handshake.cipher,
                        bits=handshake.cipher_bits,
                    )
                )
            self._evaluate(ctx, host, handshake, info)
            ctx.add_tls(info)

        await asyncio.gather(*(inspect_one(host) for host in endpoints))
        self.log.info("Inspected TLS for %d endpoints", len(ctx.result.tls))
        return len(ctx.result.tls)

    def _evaluate(
        self, ctx: ScanContext, host: str, handshake: tlsinfo.TlsHandshake, info: TLSInfo
    ) -> None:
        location = f"{host}:443"
        if handshake.not_after and handshake.not_after < datetime.now(UTC):
            info.weaknesses.append("certificate expired")
            ctx.add_finding(
                Finding(
                    title=f"Expired TLS certificate on {host}",
                    severity=Severity.MEDIUM,
                    location=location,
                    module=self.name,
                    description=f"Certificate expired on {handshake.not_after.date()}.",
                )
            )
        if handshake.subject and handshake.subject == handshake.issuer:
            info.weaknesses.append("self-signed certificate")
            ctx.add_finding(
                Finding(
                    title=f"Self-signed certificate on {host}",
                    severity=Severity.LOW,
                    location=location,
                    module=self.name,
                )
            )
        if handshake.protocol in _WEAK_PROTOCOLS:
            info.weaknesses.append(f"weak protocol {handshake.protocol}")
            ctx.add_finding(
                Finding(
                    title=f"Weak TLS protocol {handshake.protocol} on {host}",
                    severity=Severity.MEDIUM,
                    location=location,
                    module=self.name,
                )
            )
        if handshake.key_type == "RSA" and handshake.key_bits and handshake.key_bits < 2048:
            info.weaknesses.append(f"weak RSA key {handshake.key_bits}-bit")
            ctx.add_finding(
                Finding(
                    title=f"Weak RSA key ({handshake.key_bits}-bit) on {host}",
                    severity=Severity.MEDIUM,
                    location=location,
                    module=self.name,
                )
            )
