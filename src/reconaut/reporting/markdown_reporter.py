"""Markdown reporter — a readable, diffable, GitHub-friendly report."""

from __future__ import annotations

from reconaut.core.models import ScanResult, Severity
from reconaut.reporting import register_reporter
from reconaut.reporting.base import Reporter

_SEV_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


@register_reporter("md")
class MarkdownReporter(Reporter):
    name = "md"
    extension = "md"

    def render(self, result: ScanResult) -> str:
        out: list[str] = []
        add = out.append

        add(f"# Reconnaissance report — {result.target.host}")
        add("")
        add(f"- **Target:** `{result.target.raw}` ({result.target.type.value})")
        add(f"- **Profile:** {result.profile} ({'active' if result.active else 'passive'})")
        add(f"- **Started:** {result.started_at:%Y-%m-%d %H:%M:%S} UTC")
        if result.duration_s is not None:
            add(f"- **Duration:** {result.duration_s:.1f}s")
        add("")

        add("## Summary")
        add("")
        add("| Subdomains | Hosts | Web assets | URLs | TLS | Findings |")
        add("|---:|---:|---:|---:|---:|---:|")
        add(
            f"| {len(result.subdomains)} | {len(result.hosts)} | {len(result.web_assets)} "
            f"| {len(result.urls)} | {len(result.tls)} | {len(result.findings)} |"
        )
        add("")

        if result.findings:
            add("## Findings")
            add("")
            for finding in sorted(result.findings, key=lambda f: _SEV_ORDER.get(f.severity, 9)):
                location = f" — `{finding.location}`" if finding.location else ""
                add(f"- **[{finding.severity.value.upper()}]** {finding.title}{location}")
                if finding.description:
                    add(f"  - {finding.description}")
            add("")

        if result.registration:
            add("## Registration (WHOIS / RDAP)")
            add("")
            for key, value in result.registration.items():
                add(f"- **{key}:** {value}")
            add("")

        if result.subdomains:
            add(f"## Subdomains ({len(result.subdomains)})")
            add("")
            for name in sorted(result.subdomains):
                addresses = sorted(result.subdomains[name].addresses)
                suffix = f" → {', '.join(addresses)}" if addresses else ""
                add(f"- `{name}`{suffix}")
            add("")

        if result.hosts:
            add("## Hosts & open ports")
            add("")
            for ip in sorted(result.hosts):
                host = result.hosts[ip]
                names = ", ".join(sorted(host.hostnames))
                add(f"### {ip}" + (f" ({names})" if names else ""))
                if host.ports:
                    add("")
                    add("| Port | Proto | Service | Product | Version |")
                    add("|---:|:--|:--|:--|:--|")
                    for port in sorted(host.ports, key=lambda p: p.number):
                        add(
                            f"| {port.number} | {port.protocol} | {port.service or ''} "
                            f"| {port.product or ''} | {port.version or ''} |"
                        )
                    add("")
                else:
                    add("_no open ports found_")
                    add("")

        if result.web_assets:
            add("## Web assets")
            add("")
            add("| URL | Status | Title | Server | Tech |")
            add("|:--|---:|:--|:--|:--|")
            for url in sorted(result.web_assets):
                asset = result.web_assets[url]
                tech = ", ".join(t.name for t in asset.technologies)
                title = (asset.title or "").replace("|", "/")
                cells = [url, str(asset.status_code or ""), title, asset.server or "", tech]
                add("| " + " | ".join(cells) + " |")
            add("")

        if result.tls:
            add("## TLS / SSL")
            add("")
            for tls in result.tls:
                add(f"### {tls.host}:{tls.port}")
                if tls.certificate:
                    cert = tls.certificate
                    add(f"- Subject: `{cert.subject}` · Issuer: `{cert.issuer}`")
                    if cert.not_after:
                        add(f"- Valid until: {cert.not_after:%Y-%m-%d}")
                    if cert.key_type:
                        add(f"- Key: {cert.key_type} {cert.key_bits or ''}")
                enabled = sorted(p for p, on in tls.protocols.items() if on)
                if enabled:
                    add(f"- Protocols: {', '.join(enabled)}")
                if tls.weaknesses:
                    add(f"- ⚠️ Weaknesses: {', '.join(tls.weaknesses)}")
                add("")

        if result.urls:
            add(f"## URLs ({len(result.urls)})")
            add("")
            for url in sorted(result.urls)[:200]:
                url_asset = result.urls[url]
                status = f" [{url_asset.status_code}]" if url_asset.status_code else ""
                add(f"- `{url}`{status}")
            if len(result.urls) > 200:
                add(f"- _… and {len(result.urls) - 200} more_")
            add("")

        add("## Modules executed")
        add("")
        add("| Module | Phase | Status | Items | Duration |")
        add("|:--|:--|:--|---:|---:|")
        for run in result.module_runs:
            add(
                f"| {run.module} | {run.phase.value} | {run.status.value} "
                f"| {run.items_found} | {run.duration_s or 0:.2f}s |"
            )
        add("")
        add("---")
        add("_Generated by reconaut — for authorized security testing and educational use only._")
        return "\n".join(out)
