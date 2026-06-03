"""Tests for the Markdown and HTML reporters."""

from __future__ import annotations

from reconaut.core.models import (
    Finding,
    Host,
    ModuleRun,
    Port,
    ScanResult,
    Severity,
    Subdomain,
    Target,
    Technology,
    WebAsset,
)
from reconaut.core.phases import Phase
from reconaut.reporting import available_formats, get_reporter


def _sample_result() -> ScanResult:
    result = ScanResult(target=Target.parse("example.com"), profile="standard", active=True)
    result.subdomains["www.example.com"] = Subdomain(
        name="www.example.com", sources={"crtsh"}, addresses={"1.2.3.4"}, resolved=True
    )
    host = Host(ip="1.2.3.4", hostnames={"www.example.com"})
    host.ports.append(Port(number=443, service="https", product="nginx"))
    result.hosts["1.2.3.4"] = host
    result.web_assets["https://www.example.com"] = WebAsset(
        url="https://www.example.com",
        status_code=200,
        title="Example",
        server="nginx",
        technologies=[Technology(name="Nginx")],
    )
    result.findings.append(
        Finding(
            title="Missing HTTP security headers",
            severity=Severity.LOW,
            location="https://www.example.com",
            module="security-headers",
        )
    )
    result.registration["registrar"] = "Example Registrar Inc."
    result.module_runs.append(
        ModuleRun(module="crtsh-subdomains", phase=Phase.PASSIVE_OSINT, items_found=1)
    )
    return result


def test_all_three_formats_registered() -> None:
    assert set(available_formats()) >= {"json", "md", "html"}


def test_markdown_contains_key_sections() -> None:
    md = get_reporter("md").render(_sample_result())  # type: ignore[union-attr]
    assert "# Reconnaissance report — example.com" in md
    assert "## Findings" in md
    assert "Missing HTTP security headers" in md
    assert "www.example.com" in md
    assert "Example Registrar Inc." in md


def test_html_renders_valid_document() -> None:
    html = get_reporter("html").render(_sample_result())  # type: ignore[union-attr]
    assert html.startswith("<!DOCTYPE html>")
    assert "</html>" in html
    assert "example.com" in html
    assert "Missing HTTP security headers" in html
    assert "Example Registrar Inc." in html
