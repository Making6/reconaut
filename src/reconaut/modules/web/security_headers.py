"""Flag missing HTTP security headers on discovered web assets (active)."""

from __future__ import annotations

from reconaut.core.context import ScanContext
from reconaut.core.models import Finding, Severity
from reconaut.core.phases import Phase
from reconaut.core.registry import register
from reconaut.modules.base import Module
from reconaut.native.http import SECURITY_HEADERS


@register
class SecurityHeadersModule(Module):
    name = "security-headers"
    phase = Phase.WEB_FINGERPRINT
    description = "Record and flag missing HTTP security headers on discovered web assets."

    def applicable(self, ctx: ScanContext) -> bool:
        return bool(ctx.result.web_assets)

    async def run(self, ctx: ScanContext) -> int:
        findings = 0
        for asset in ctx.result.web_assets.values():
            asset.security_headers = {h: asset.headers.get(h) for h in SECURITY_HEADERS}
            missing = [h for h in SECURITY_HEADERS if h not in asset.headers]
            if missing:
                ctx.add_finding(
                    Finding(
                        title="Missing HTTP security headers",
                        severity=Severity.LOW,
                        location=asset.url,
                        module=self.name,
                        description="Missing: " + ", ".join(missing),
                    )
                )
                findings += 1
        return findings
