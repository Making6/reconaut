"""Shared scan state passed to every module.

A :class:`ScanContext` wraps the growing :class:`~reconaut.core.models.ScanResult`
and exposes ``add_*`` helpers that merge new data idempotently (deduplicating and
unioning provenance). Mutations are plain, non-awaiting operations, which makes
them atomic under asyncio even though modules within a phase run concurrently.
"""

from __future__ import annotations

from collections.abc import Iterable

from reconaut.config import ReconConfig
from reconaut.core.models import (
    DNSRecord,
    Email,
    Finding,
    Host,
    ModuleRun,
    Port,
    ScanResult,
    Subdomain,
    Target,
    TLSInfo,
    UrlAsset,
    WebAsset,
)
from reconaut.utils.logging import get_logger


class ScanContext:
    """Holds configuration and the accumulating result for one scan."""

    def __init__(self, target: Target, config: ReconConfig) -> None:
        self.target = target
        self.config = config
        self.result = ScanResult(target=target, profile=config.profile, active=config.active)
        self.log = get_logger("context")

    # -- subdomains / DNS --------------------------------------------------- #
    def add_subdomain(self, name: str, source: str, addresses: Iterable[str] | None = None) -> None:
        name = name.strip().lower().rstrip(".")
        if not name:
            return
        sub = self.result.subdomains.get(name)
        if sub is None:
            sub = Subdomain(name=name)
            self.result.subdomains[name] = sub
        sub.sources.add(source)
        if addresses:
            sub.addresses.update(addresses)
            sub.resolved = True

    def add_dns_record(self, record_type: str, value: str) -> None:
        record = DNSRecord(record_type=record_type.upper(), value=value)
        if record not in self.result.dns_records:
            self.result.dns_records.append(record)

    # -- hosts / ports ------------------------------------------------------ #
    def add_host(
        self, ip: str, hostnames: Iterable[str] | None = None, source: str | None = None
    ) -> Host:
        host = self.result.hosts.get(ip)
        if host is None:
            host = Host(ip=ip)
            self.result.hosts[ip] = host
        if hostnames:
            host.hostnames.update(hostnames)
        if source:
            host.sources.add(source)
        return host

    def add_port(self, ip: str, port: Port, source: str | None = None) -> None:
        host = self.add_host(ip, source=source)
        for existing in host.ports:
            if existing.number == port.number and existing.protocol == port.protocol:
                existing.service = existing.service or port.service
                existing.product = existing.product or port.product
                existing.version = existing.version or port.version
                existing.banner = existing.banner or port.banner
                return
        host.ports.append(port)

    # -- web ---------------------------------------------------------------- #
    def add_web_asset(self, asset: WebAsset) -> WebAsset:
        existing = self.result.web_assets.get(asset.url)
        if existing is None:
            self.result.web_assets[asset.url] = asset
            return asset
        existing.sources |= asset.sources
        existing.status_code = existing.status_code or asset.status_code
        existing.title = existing.title or asset.title
        existing.server = existing.server or asset.server
        existing.ip = existing.ip or asset.ip
        existing.waf = existing.waf or asset.waf
        existing.screenshot = existing.screenshot or asset.screenshot
        if asset.headers:
            existing.headers.update(asset.headers)
        if asset.security_headers:
            existing.security_headers.update(asset.security_headers)
        existing.technologies.extend(asset.technologies)
        return existing

    def add_url(self, url: str, source: str | None = None, status: int | None = None) -> None:
        if url not in self.result.urls:
            self.result.urls[url] = UrlAsset(url=url, source=source, status_code=status)

    # -- misc --------------------------------------------------------------- #
    def add_email(self, address: str, source: str) -> None:
        address = address.strip().lower()
        if not address:
            return
        email = self.result.emails.get(address)
        if email is None:
            email = Email(address=address)
            self.result.emails[address] = email
        email.sources.add(source)

    def add_tls(self, tls: TLSInfo) -> None:
        self.result.tls.append(tls)

    def add_finding(self, finding: Finding) -> None:
        self.result.findings.append(finding)

    def set_registration(self, key: str, value: str) -> None:
        self.result.registration[key] = value

    def record_run(self, run: ModuleRun) -> None:
        self.result.module_runs.append(run)

    # -- helpers ------------------------------------------------------------ #
    def total_items(self) -> int:
        """Rough count of discovered artefacts, used to attribute findings to modules."""
        r = self.result
        return (
            len(r.subdomains)
            + len(r.dns_records)
            + len(r.hosts)
            + len(r.web_assets)
            + len(r.urls)
            + len(r.emails)
            + len(r.tls)
            + len(r.findings)
        )

    def web_targets(self) -> list[str]:
        """Best-effort list of URLs/hosts worth probing for web-layer modules."""
        if self.result.web_assets:
            return list(self.result.web_assets)
        if self.target.url:
            return [self.target.url]
        return [self.target.host]
