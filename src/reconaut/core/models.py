"""Typed domain models shared across the whole pipeline.

Every adapter, module and reporter speaks in terms of these pydantic models, so
data flows through the engine fully validated and serialises cleanly to JSON.
"""

from __future__ import annotations

import ipaddress
from datetime import UTC, datetime
from enum import StrEnum
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field

from reconaut.core.phases import Phase


def _utcnow() -> datetime:
    """Timezone-aware current time (used as a default factory)."""
    return datetime.now(UTC)


# --------------------------------------------------------------------------- #
# Target
# --------------------------------------------------------------------------- #
class TargetType(StrEnum):
    DOMAIN = "domain"
    IP = "ip"
    CIDR = "cidr"
    URL = "url"


class Target(BaseModel):
    """A normalised scan target derived from raw user input."""

    raw: str
    type: TargetType
    host: str = Field(description="Bare hostname or IP, without scheme or path")
    url: str | None = Field(default=None, description="Full URL when the input was a URL")

    @classmethod
    def parse(cls, raw: str) -> Target:
        """Classify and normalise a raw target string.

        Recognises URLs (anything with a scheme), CIDR ranges, bare IP addresses
        and, by default, domain names.
        """
        value = raw.strip()
        if "://" in value:
            parsed = urlparse(value)
            host = parsed.hostname or ""
            return cls(raw=raw, type=TargetType.URL, host=host, url=value)
        if "/" in value:
            try:
                ipaddress.ip_network(value, strict=False)
                return cls(raw=raw, type=TargetType.CIDR, host=value)
            except ValueError:
                pass
        try:
            ipaddress.ip_address(value)
            return cls(raw=raw, type=TargetType.IP, host=value)
        except ValueError:
            return cls(raw=raw, type=TargetType.DOMAIN, host=value.lower())


# --------------------------------------------------------------------------- #
# DNS / subdomains
# --------------------------------------------------------------------------- #
class DNSRecord(BaseModel):
    record_type: str
    value: str


class Subdomain(BaseModel):
    name: str
    sources: set[str] = Field(default_factory=set, description="Modules/tools that found it")
    addresses: set[str] = Field(default_factory=set, description="Resolved A/AAAA addresses")
    resolved: bool = False


# --------------------------------------------------------------------------- #
# Hosts, ports, services
# --------------------------------------------------------------------------- #
class PortState(StrEnum):
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"


class Port(BaseModel):
    number: int
    protocol: str = "tcp"
    state: PortState = PortState.OPEN
    service: str | None = None
    product: str | None = None
    version: str | None = None
    banner: str | None = None


class Host(BaseModel):
    ip: str
    hostnames: set[str] = Field(default_factory=set)
    ports: list[Port] = Field(default_factory=list)
    os: str | None = None
    sources: set[str] = Field(default_factory=set)


# --------------------------------------------------------------------------- #
# TLS / SSL
# --------------------------------------------------------------------------- #
class Certificate(BaseModel):
    subject: str | None = None
    issuer: str | None = None
    sans: list[str] = Field(default_factory=list)
    not_before: datetime | None = None
    not_after: datetime | None = None
    serial: str | None = None
    signature_algorithm: str | None = None
    key_type: str | None = None
    key_bits: int | None = None


class Cipher(BaseModel):
    protocol: str
    name: str
    bits: int | None = None
    strength: str | None = None


class TLSInfo(BaseModel):
    host: str
    port: int = 443
    certificate: Certificate | None = None
    protocols: dict[str, bool] = Field(default_factory=dict, description="protocol -> enabled")
    ciphers: list[Cipher] = Field(default_factory=list)
    weaknesses: list[str] = Field(default_factory=list)
    sources: set[str] = Field(default_factory=set)


# --------------------------------------------------------------------------- #
# Web
# --------------------------------------------------------------------------- #
class Technology(BaseModel):
    name: str
    version: str | None = None
    categories: list[str] = Field(default_factory=list)
    sources: set[str] = Field(default_factory=set)


class WebAsset(BaseModel):
    """A live HTTP(S) endpoint and what we learned about it."""

    url: str
    status_code: int | None = None
    title: str | None = None
    server: str | None = None
    content_type: str | None = None
    ip: str | None = None
    technologies: list[Technology] = Field(default_factory=list)
    headers: dict[str, str] = Field(default_factory=dict)
    security_headers: dict[str, str | None] = Field(default_factory=dict)
    waf: str | None = None
    screenshot: str | None = None
    sources: set[str] = Field(default_factory=set)


class UrlAsset(BaseModel):
    """A URL discovered via crawling, historical archives or content discovery."""

    url: str
    status_code: int | None = None
    source: str | None = None


class Email(BaseModel):
    address: str
    sources: set[str] = Field(default_factory=set)


# --------------------------------------------------------------------------- #
# Findings
# --------------------------------------------------------------------------- #
class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]


class Finding(BaseModel):
    """A noteworthy observation (e.g. missing security header, nuclei match)."""

    title: str
    severity: Severity = Severity.INFO
    description: str | None = None
    evidence: str | None = None
    location: str | None = None
    module: str | None = None
    references: list[str] = Field(default_factory=list)


# --------------------------------------------------------------------------- #
# Bookkeeping
# --------------------------------------------------------------------------- #
class RunStatus(StrEnum):
    OK = "ok"
    SKIPPED = "skipped"
    FAILED = "failed"


class ModuleRun(BaseModel):
    """Execution record for a single module run, for transparency and reporting."""

    module: str
    phase: Phase
    tool: str | None = None
    status: RunStatus = RunStatus.OK
    started_at: datetime = Field(default_factory=_utcnow)
    finished_at: datetime | None = None
    duration_s: float | None = None
    items_found: int = 0
    detail: str | None = None


# --------------------------------------------------------------------------- #
# Aggregate result
# --------------------------------------------------------------------------- #
class ScanResult(BaseModel):
    """The single object every module enriches and every reporter consumes."""

    model_config = ConfigDict(validate_assignment=True)

    target: Target
    profile: str = "default"
    active: bool = False
    started_at: datetime = Field(default_factory=_utcnow)
    finished_at: datetime | None = None

    subdomains: dict[str, Subdomain] = Field(default_factory=dict)
    dns_records: list[DNSRecord] = Field(default_factory=list)
    hosts: dict[str, Host] = Field(default_factory=dict)
    web_assets: dict[str, WebAsset] = Field(default_factory=dict)
    urls: dict[str, UrlAsset] = Field(default_factory=dict)
    tls: list[TLSInfo] = Field(default_factory=list)
    emails: dict[str, Email] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    module_runs: list[ModuleRun] = Field(default_factory=list)
    registration: dict[str, str] = Field(default_factory=dict, description="WHOIS/RDAP summary")

    @property
    def duration_s(self) -> float | None:
        if self.finished_at is None:
            return None
        return (self.finished_at - self.started_at).total_seconds()
