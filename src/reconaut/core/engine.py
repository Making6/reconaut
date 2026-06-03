"""The orchestration engine.

Runs the enabled modules phase by phase in :data:`~reconaut.core.phases.PHASE_ORDER`.
Within a phase, modules run concurrently (bounded by ``config.concurrency``); data
produced in one phase feeds the next. Active phases are skipped unless the operator
opted in with ``--active``.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

from reconaut.config import ReconConfig
from reconaut.core.context import ScanContext
from reconaut.core.models import ModuleRun, RunStatus, ScanResult, Target
from reconaut.core.phases import PHASE_ORDER, Phase, is_active, phase_label
from reconaut.core.registry import iter_modules, load_builtin_modules
from reconaut.modules.base import Module
from reconaut.utils.logging import console, get_logger


def _now() -> datetime:
    return datetime.now(UTC)


class ReconEngine:
    """Coordinates modules to produce a :class:`ScanResult` for a target."""

    def __init__(self, config: ReconConfig) -> None:
        self.config = config
        self.log = get_logger("engine")

    async def run(self, target: Target) -> ScanResult:
        ctx = ScanContext(target=target, config=self.config)
        load_builtin_modules()
        modules = [m for m in iter_modules() if m.is_enabled(self.config)]

        console.print(
            f"[bold cyan]reconaut[/] scanning [bold]{target.host}[/] "
            f"([dim]{target.type.value}[/]) · profile [bold]{self.config.profile}[/] · "
            f"mode [bold]{'active' if self.config.active else 'passive'}[/]"
        )

        for phase in PHASE_ORDER:
            if phase is Phase.REPORTING or not self.config.phase_enabled(phase):
                continue
            phase_modules = [m for m in modules if m.phase is phase]
            if not phase_modules:
                continue
            if is_active(phase) and not self.config.active:
                self.log.info(
                    "Skipping active phase '%s' (passive mode — pass --active to enable)",
                    phase_label(phase),
                )
                continue
            await self._run_phase(phase, phase_modules, ctx)

        ctx.result.finished_at = _now()
        return ctx.result

    async def _run_phase(self, phase: Phase, modules: list[Module], ctx: ScanContext) -> None:
        names = ", ".join(m.name for m in modules)
        console.print(f"[bold]▶[/] [cyan]{phase_label(phase)}[/] [dim]· {names}[/]")
        semaphore = asyncio.Semaphore(max(1, self.config.concurrency))

        async def _guarded(module: Module) -> None:
            async with semaphore:
                await self._run_module(module, ctx)

        await asyncio.gather(*(_guarded(m) for m in modules))

    async def _run_module(self, module: Module, ctx: ScanContext) -> None:
        run = ModuleRun(module=module.name, phase=module.phase, tool=module.tool_name)
        start = _now()
        try:
            if not module.applicable(ctx):
                run.status = RunStatus.SKIPPED
                run.detail = "not applicable to this target/state"
            else:
                run.items_found = await module.run(ctx)
        except Exception as exc:
            run.status = RunStatus.FAILED
            run.detail = f"{type(exc).__name__}: {exc}"
            self.log.warning("Module '%s' failed: %s", module.name, exc)
        finally:
            run.finished_at = _now()
            run.duration_s = (run.finished_at - start).total_seconds()
            ctx.record_run(run)
