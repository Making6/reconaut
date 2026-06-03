"""Runtime configuration and built-in scan profiles.

Defaults live in code (so reconaut works identically whether run from a checkout
or an installed wheel). A profile is just a named set of overrides; the CLI can
layer further overrides on top, and an optional YAML file (``--config``) can
override anything for advanced users.

Ethics note: ``active`` is deliberately **never** set by a profile. Active phases
only run when the operator passes ``--active`` on the command line, no matter
which profile is selected.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from reconaut.core.phases import PHASE_ORDER, Phase

# Environment variables consulted for third-party API keys.
_API_KEY_ENV = {
    "shodan": "SHODAN_API_KEY",
    "virustotal": "VT_API_KEY",
    "securitytrails": "SECURITYTRAILS_API_KEY",
}


class ReconConfig(BaseModel):
    """Effective configuration for a single scan run."""

    profile: str = "standard"
    active: bool = False  # set by CLI only; profiles never enable active scanning

    enabled_phases: list[Phase] = Field(default_factory=lambda: list(PHASE_ORDER))
    enable_vuln: bool = False  # nuclei is opt-in even within an enabled VULN phase

    concurrency: int = 10
    tool_timeout: int = 300  # seconds, per external-tool invocation
    http_timeout: float = 10.0
    rate_limit: int = 0  # requests/sec for native HTTP probing; 0 = unlimited

    dns_resolvers: list[str] = Field(default_factory=lambda: ["1.1.1.1", "8.8.8.8"])
    ports: str = "top-1000"
    wordlist: Path | None = None

    output_dir: Path = Path("output")
    formats: list[str] = Field(default_factory=lambda: ["json", "md", "html"])

    api_keys: dict[str, str] = Field(default_factory=dict)

    def phase_enabled(self, phase: Phase) -> bool:
        return phase in self.enabled_phases


# Built-in profiles. Each maps to a dict of ReconConfig field overrides.
# REPORTING is always included so a report is produced regardless of profile.
_PASSIVE = [Phase.PASSIVE_OSINT, Phase.DNS, Phase.REPORTING]
_STANDARD = [
    Phase.PASSIVE_OSINT,
    Phase.DNS,
    Phase.HOST_DISCOVERY,
    Phase.TLS,
    Phase.WEB_FINGERPRINT,
    Phase.REPORTING,
]
# Web-app focused: everything web-relevant incl. content discovery, but NO port scan
# (useful for single web hosts / labs where scanning shared infra is slow and pointless).
_WEB = [
    Phase.PASSIVE_OSINT,
    Phase.DNS,
    Phase.HOST_DISCOVERY,
    Phase.TLS,
    Phase.WEB_FINGERPRINT,
    Phase.CONTENT_DISCOVERY,
    Phase.REPORTING,
]
_FULL = [p for p in PHASE_ORDER if p is not Phase.VULN]
_FULL_VULN = list(PHASE_ORDER)

PROFILES: dict[str, dict[str, Any]] = {
    "passive": {"enabled_phases": _PASSIVE, "ports": "top-100"},
    "standard": {"enabled_phases": _STANDARD, "ports": "top-100"},
    "web": {"enabled_phases": _WEB, "ports": "top-100"},
    "full": {"enabled_phases": _FULL, "ports": "top-1000"},
    "full-vuln": {"enabled_phases": _FULL_VULN, "ports": "top-1000", "enable_vuln": True},
}

DEFAULT_PROFILE = "standard"


def _load_api_keys() -> dict[str, str]:
    return {name: os.environ[env] for name, env in _API_KEY_ENV.items() if os.environ.get(env)}


def load_config(
    profile: str = DEFAULT_PROFILE,
    *,
    overrides: dict[str, Any] | None = None,
    config_file: Path | None = None,
) -> ReconConfig:
    """Build an effective :class:`ReconConfig` from profile, file and CLI overrides.

    Precedence (lowest to highest): code defaults → profile → YAML file → CLI overrides.
    """
    if profile not in PROFILES:
        valid = ", ".join(sorted(PROFILES))
        raise ValueError(f"Unknown profile {profile!r}. Available profiles: {valid}")

    data: dict[str, Any] = {"profile": profile}
    data.update(PROFILES[profile])

    if config_file is not None:
        loaded = yaml.safe_load(config_file.read_text(encoding="utf-8")) or {}
        if not isinstance(loaded, dict):
            raise ValueError(f"Config file {config_file} must contain a YAML mapping")
        data.update(loaded)

    if overrides:
        data.update({k: v for k, v in overrides.items() if v is not None})

    config = ReconConfig(**data)
    # API keys always come from the environment, never from disk.
    config.api_keys = _load_api_keys()
    return config
