"""Reconnaissance pipeline phases and their ordering.

The engine runs phases in :data:`PHASE_ORDER`. Within a phase, modules run
concurrently; data produced by one phase (e.g. resolved subdomains) feeds the
next (e.g. live-host discovery). Phases flagged :func:`is_active` make direct,
potentially intrusive contact with the target and are skipped in passive mode.
"""

from __future__ import annotations

from enum import StrEnum


class Phase(StrEnum):
    """A stage of the reconnaissance pipeline."""

    PASSIVE_OSINT = "passive_osint"
    DNS = "dns"
    HOST_DISCOVERY = "host_discovery"
    PORT_SCAN = "port_scan"
    TLS = "tls"
    WEB_FINGERPRINT = "web_fingerprint"
    CONTENT_DISCOVERY = "content_discovery"
    SCREENSHOT = "screenshot"
    VULN = "vuln"
    REPORTING = "reporting"


# Canonical execution order.
PHASE_ORDER: tuple[Phase, ...] = (
    Phase.PASSIVE_OSINT,
    Phase.DNS,
    Phase.HOST_DISCOVERY,
    Phase.PORT_SCAN,
    Phase.TLS,
    Phase.WEB_FINGERPRINT,
    Phase.CONTENT_DISCOVERY,
    Phase.SCREENSHOT,
    Phase.VULN,
    Phase.REPORTING,
)

# Phases that send traffic to / interact directly with the target's own
# infrastructure. Passive OSINT and DNS (recursive resolvers) are not listed:
# they query third-party sources rather than the target itself.
_ACTIVE_PHASES: frozenset[Phase] = frozenset(
    {
        Phase.HOST_DISCOVERY,
        Phase.PORT_SCAN,
        Phase.TLS,
        Phase.WEB_FINGERPRINT,
        Phase.CONTENT_DISCOVERY,
        Phase.SCREENSHOT,
        Phase.VULN,
    }
)


def is_active(phase: Phase) -> bool:
    """Return ``True`` if the phase makes direct contact with the target."""
    return phase in _ACTIVE_PHASES


def phase_label(phase: Phase) -> str:
    """Human-friendly phase title for the UI and reports."""
    return {
        Phase.PASSIVE_OSINT: "Passive OSINT",
        Phase.DNS: "DNS enumeration",
        Phase.HOST_DISCOVERY: "Live-host discovery",
        Phase.PORT_SCAN: "Port & service scan",
        Phase.TLS: "TLS / SSL analysis",
        Phase.WEB_FINGERPRINT: "Web fingerprinting",
        Phase.CONTENT_DISCOVERY: "Content discovery",
        Phase.SCREENSHOT: "Screenshots",
        Phase.VULN: "Vulnerability templates",
        Phase.REPORTING: "Reporting",
    }[phase]
