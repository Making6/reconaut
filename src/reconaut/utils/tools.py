"""Catalogue and runtime detection of the external tools reconaut can orchestrate.

reconaut never *requires* these tools: every capability has a pure-Python fallback
in :mod:`reconaut.native`. The catalogue below lets ``reconaut check-tools`` report
what is installed and how to install what is missing, and lets adapters degrade
gracefully when their backing binary is absent.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from enum import StrEnum


class ToolCategory(StrEnum):
    """Recon stage a tool primarily contributes to (used for grouping in the UI)."""

    PASSIVE_OSINT = "passive_osint"
    DNS = "dns"
    HOST_DISCOVERY = "host_discovery"
    PORT_SCAN = "port_scan"
    TLS = "tls"
    WEB_FINGERPRINT = "web_fingerprint"
    CONTENT_DISCOVERY = "content_discovery"
    SCREENSHOT = "screenshot"
    VULN = "vuln"


@dataclass(frozen=True)
class ExternalTool:
    """Static metadata describing an external tool reconaut knows how to drive."""

    name: str
    binary: str
    category: ToolCategory
    description: str
    install_hint: str
    url: str = ""


@dataclass
class ToolStatus:
    """Result of probing the local machine for a given :class:`ExternalTool`."""

    tool: ExternalTool
    available: bool
    path: str | None = None
    version: str | None = None


# The canonical catalogue. Keep this list curated and ordered by category — it is
# the single source of truth for `check-tools` and for adapter availability checks.
KNOWN_TOOLS: tuple[ExternalTool, ...] = (
    # ---- Passive OSINT ----
    ExternalTool(
        "subfinder",
        "subfinder",
        ToolCategory.PASSIVE_OSINT,
        "Fast passive subdomain enumeration from many OSINT sources",
        "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
        "https://github.com/projectdiscovery/subfinder",
    ),
    ExternalTool(
        "amass",
        "amass",
        ToolCategory.PASSIVE_OSINT,
        "In-depth attack-surface mapping and asset discovery (OWASP)",
        "go install github.com/owasp-amass/amass/v4/...@master",
        "https://github.com/owasp-amass/amass",
    ),
    ExternalTool(
        "theHarvester",
        "theHarvester",
        ToolCategory.PASSIVE_OSINT,
        "Emails, subdomains and hosts from public sources",
        "pipx install theHarvester",
        "https://github.com/laramies/theHarvester",
    ),
    ExternalTool(
        "shodan",
        "shodan",
        ToolCategory.PASSIVE_OSINT,
        "Shodan CLI (requires an API key) for exposed-host intelligence",
        "pipx install shodan",
        "https://cli.shodan.io/",
    ),
    # ---- DNS ----
    ExternalTool(
        "dnsx",
        "dnsx",
        ToolCategory.DNS,
        "Fast, multi-purpose DNS toolkit (resolution, records)",
        "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
        "https://github.com/projectdiscovery/dnsx",
    ),
    # ---- Host discovery ----
    ExternalTool(
        "httpx",
        "httpx",
        ToolCategory.HOST_DISCOVERY,
        "Probe hosts for live HTTP/S services and metadata (ProjectDiscovery)",
        "go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
        "https://github.com/projectdiscovery/httpx",
    ),
    # ---- Port scanning ----
    ExternalTool(
        "nmap",
        "nmap",
        ToolCategory.PORT_SCAN,
        "The reference network/port/service scanner",
        "apt install nmap  |  brew install nmap  |  winget install Insecure.Nmap",
        "https://nmap.org/",
    ),
    ExternalTool(
        "naabu",
        "naabu",
        ToolCategory.PORT_SCAN,
        "Fast SYN/CONNECT port scanner (ProjectDiscovery)",
        "go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
        "https://github.com/projectdiscovery/naabu",
    ),
    ExternalTool(
        "masscan",
        "masscan",
        ToolCategory.PORT_SCAN,
        "Internet-scale asynchronous port scanner",
        "apt install masscan  |  brew install masscan",
        "https://github.com/robertdavidgraham/masscan",
    ),
    # ---- TLS / SSL ----
    ExternalTool(
        "sslscan",
        "sslscan",
        ToolCategory.TLS,
        "Enumerate supported TLS protocols, ciphers and certificate details",
        "apt install sslscan  |  brew install sslscan",
        "https://github.com/rbsec/sslscan",
    ),
    ExternalTool(
        "testssl.sh",
        "testssl.sh",
        ToolCategory.TLS,
        "Thorough TLS/SSL configuration and vulnerability checker",
        "git clone https://github.com/drwetter/testssl.sh",
        "https://testssl.sh/",
    ),
    ExternalTool(
        "sslyze",
        "sslyze",
        ToolCategory.TLS,
        "Fast, scriptable TLS configuration scanner (Python)",
        "pipx install sslyze",
        "https://github.com/nabla-c0d3/sslyze",
    ),
    # ---- Web fingerprinting ----
    ExternalTool(
        "whatweb",
        "whatweb",
        ToolCategory.WEB_FINGERPRINT,
        "Identify web technologies, frameworks and server software",
        "apt install whatweb  |  gem install whatweb",
        "https://github.com/urbanadventurer/WhatWeb",
    ),
    ExternalTool(
        "wafw00f",
        "wafw00f",
        ToolCategory.WEB_FINGERPRINT,
        "Detect and fingerprint web application firewalls",
        "pipx install wafw00f",
        "https://github.com/EnableSecurity/wafw00f",
    ),
    # ---- Content discovery ----
    ExternalTool(
        "ffuf",
        "ffuf",
        ToolCategory.CONTENT_DISCOVERY,
        "Fast web fuzzer for directory/file and parameter discovery",
        "go install github.com/ffuf/ffuf/v2@latest",
        "https://github.com/ffuf/ffuf",
    ),
    ExternalTool(
        "gobuster",
        "gobuster",
        ToolCategory.CONTENT_DISCOVERY,
        "Directory/DNS/vhost brute-forcer",
        "go install github.com/OJ/gobuster/v3@latest",
        "https://github.com/OJ/gobuster",
    ),
    ExternalTool(
        "feroxbuster",
        "feroxbuster",
        ToolCategory.CONTENT_DISCOVERY,
        "Recursive content discovery (Rust)",
        "cargo install feroxbuster  |  apt install feroxbuster",
        "https://github.com/epi052/feroxbuster",
    ),
    ExternalTool(
        "gau",
        "gau",
        ToolCategory.CONTENT_DISCOVERY,
        "Fetch known URLs from Wayback, Common Crawl, OTX, URLScan",
        "go install github.com/lc/gau/v2/cmd/gau@latest",
        "https://github.com/lc/gau",
    ),
    ExternalTool(
        "waybackurls",
        "waybackurls",
        ToolCategory.CONTENT_DISCOVERY,
        "Fetch historical URLs from the Wayback Machine",
        "go install github.com/tomnomnom/waybackurls@latest",
        "https://github.com/tomnomnom/waybackurls",
    ),
    ExternalTool(
        "katana",
        "katana",
        ToolCategory.CONTENT_DISCOVERY,
        "Next-generation crawling and spidering framework",
        "go install github.com/projectdiscovery/katana/cmd/katana@latest",
        "https://github.com/projectdiscovery/katana",
    ),
    # ---- Screenshots ----
    ExternalTool(
        "gowitness",
        "gowitness",
        ToolCategory.SCREENSHOT,
        "Headless-Chrome web screenshotting for visual recon",
        "go install github.com/sensepost/gowitness@latest",
        "https://github.com/sensepost/gowitness",
    ),
    # ---- Templated vulnerability checks (opt-in) ----
    ExternalTool(
        "nuclei",
        "nuclei",
        ToolCategory.VULN,
        "Template-based vulnerability/exposure scanner (ProjectDiscovery)",
        "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
        "https://github.com/projectdiscovery/nuclei",
    ),
)

# Fast lookup by tool name.
TOOLS_BY_NAME: dict[str, ExternalTool] = {t.name: t for t in KNOWN_TOOLS}


def _probe_version(binary: str) -> str | None:
    """Best-effort version string. Never raises; returns ``None`` on any problem."""
    for flag in ("-version", "--version", "-V", "version"):
        try:
            proc = subprocess.run(
                [binary, flag],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        out = (proc.stdout or proc.stderr or "").strip()
        if out:
            # Return the first non-empty line, trimmed to something printable.
            first = next((line.strip() for line in out.splitlines() if line.strip()), "")
            return first[:80] if first else None
    return None


def detect_tool(tool: ExternalTool, *, probe_version: bool = False) -> ToolStatus:
    """Check whether ``tool`` is on ``PATH`` and, optionally, its version."""
    path = shutil.which(tool.binary)
    if path is None:
        return ToolStatus(tool=tool, available=False)
    version = _probe_version(tool.binary) if probe_version else None
    return ToolStatus(tool=tool, available=True, path=path, version=version)


def detect_all(*, probe_version: bool = False) -> list[ToolStatus]:
    """Detect every tool in :data:`KNOWN_TOOLS`."""
    return [detect_tool(t, probe_version=probe_version) for t in KNOWN_TOOLS]


def is_available(name: str) -> bool:
    """Return ``True`` if the named tool is installed and on ``PATH``."""
    tool = TOOLS_BY_NAME.get(name)
    return tool is not None and shutil.which(tool.binary) is not None
