"""Engine smoke test that exercises orchestration without touching the network.

A passive scan of an IP target only triggers the native ``dns-resolve`` module
(which just records the IP); domain-only and tool-backed modules are skipped, so
no DNS/HTTP traffic is generated.
"""

from __future__ import annotations

from reconaut.config import load_config
from reconaut.core.engine import ReconEngine
from reconaut.core.models import RunStatus, Target


async def test_passive_ip_scan_is_offline_and_records_host() -> None:
    config = load_config("passive")
    result = await ReconEngine(config).run(Target.parse("192.0.2.1"))

    assert result.finished_at is not None
    assert "192.0.2.1" in result.hosts

    runs = {run.module: run for run in result.module_runs}
    assert runs["dns-resolve"].status is RunStatus.OK
    # Domain-only passive modules are present but skipped for an IP target.
    assert runs["rdap-whois"].status is RunStatus.SKIPPED
