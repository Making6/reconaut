"""Async DNS resolution and record enumeration via dnspython."""

from __future__ import annotations

from collections.abc import Iterable, Sequence

import dns.asyncresolver
import dns.exception

from reconaut.utils.logging import get_logger

_log = get_logger("native.dns")

DEFAULT_RECORD_TYPES: tuple[str, ...] = ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME")


def _resolver(nameservers: Sequence[str], timeout: float = 5.0) -> dns.asyncresolver.Resolver:
    resolver = dns.asyncresolver.Resolver(configure=False)
    resolver.nameservers = list(nameservers)
    resolver.timeout = timeout
    resolver.lifetime = timeout
    return resolver


async def resolve_records(
    domain: str,
    nameservers: Sequence[str],
    record_types: Iterable[str] = DEFAULT_RECORD_TYPES,
) -> list[tuple[str, str]]:
    """Return ``(record_type, value)`` pairs for the given record types."""
    resolver = _resolver(nameservers)
    records: list[tuple[str, str]] = []
    for record_type in record_types:
        try:
            answer = await resolver.resolve(domain, record_type)
        except dns.exception.DNSException:
            continue
        for rdata in answer:
            records.append((record_type, str(rdata.to_text())))
    return records


async def resolve_addresses(name: str, nameservers: Sequence[str]) -> set[str]:
    """Resolve a name to the set of its A and AAAA addresses."""
    resolver = _resolver(nameservers)
    addresses: set[str] = set()
    for record_type in ("A", "AAAA"):
        try:
            answer = await resolver.resolve(name, record_type)
        except dns.exception.DNSException:
            continue
        for rdata in answer:
            addresses.add(str(rdata.to_text()))
    return addresses
