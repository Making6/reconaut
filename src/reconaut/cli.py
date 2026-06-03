"""Command-line interface for reconaut (Typer + Rich)."""

from __future__ import annotations

import asyncio
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Annotated

import typer
from rich.table import Table

from reconaut import __version__
from reconaut.config import DEFAULT_PROFILE, PROFILES, load_config
from reconaut.core.engine import ReconEngine
from reconaut.core.models import ScanResult, Target
from reconaut.core.phases import phase_label
from reconaut.core.registry import iter_modules, load_builtin_modules
from reconaut.reporting import available_formats, get_reporter
from reconaut.utils.banner import print_banner
from reconaut.utils.logging import console, setup_logging
from reconaut.utils.tools import detect_all

app = typer.Typer(
    add_completion=False,
    rich_markup_mode="rich",
    no_args_is_help=True,
    help="reconaut — modular reconnaissance orchestration for authorized pentesting.",
)


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"reconaut {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    ctx: typer.Context,
    verbose: Annotated[
        int, typer.Option("-v", "--verbose", count=True, help="Increase log verbosity (-v, -vv).")
    ] = 0,
    no_banner: Annotated[
        bool, typer.Option("--no-banner", help="Do not print the startup banner.")
    ] = False,
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    """Global options shared by all commands."""
    setup_logging(verbose)
    ctx.obj = {"verbose": verbose, "no_banner": no_banner}


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", value).strip("_") or "target"


def _summary_table(result: ScanResult) -> Table:
    table = Table(title="Scan summary", title_style="bold cyan", show_header=False, box=None)
    table.add_column(style="dim")
    table.add_column(style="bold")
    rows = {
        "Target": result.target.host,
        "Profile": f"{result.profile} ({'active' if result.active else 'passive'})",
        "Subdomains": str(len(result.subdomains)),
        "Hosts": str(len(result.hosts)),
        "Web assets": str(len(result.web_assets)),
        "URLs": str(len(result.urls)),
        "Emails": str(len(result.emails)),
        "TLS endpoints": str(len(result.tls)),
        "Findings": str(len(result.findings)),
        "Modules run": str(len(result.module_runs)),
        "Duration": f"{result.duration_s:.1f}s" if result.duration_s is not None else "-",
    }
    for key, value in rows.items():
        table.add_row(key, value)
    return table


@app.command()
def scan(
    ctx: typer.Context,
    target: Annotated[str, typer.Argument(metavar="TARGET", help="Domain, IP, CIDR or URL.")],
    profile: Annotated[
        str, typer.Option("-p", "--profile", help="Scan profile.")
    ] = DEFAULT_PROFILE,
    active: Annotated[
        bool, typer.Option("--active/--passive", help="Enable phases that contact the target.")
    ] = False,
    output: Annotated[Path, typer.Option("-o", "--output", help="Output directory.")] = Path(
        "output"
    ),
    fmt: Annotated[
        list[str] | None, typer.Option("-f", "--format", help="Report formats (repeatable).")
    ] = None,
    concurrency: Annotated[
        int | None, typer.Option("-c", "--concurrency", help="Max concurrent modules.")
    ] = None,
    config_file: Annotated[
        Path | None,
        typer.Option("--config", exists=True, dir_okay=False, help="YAML config overrides."),
    ] = None,
    yes: Annotated[
        bool, typer.Option("-y", "--yes", help="Confirm authorization for active scans.")
    ] = False,
) -> None:
    """Run a reconnaissance scan against TARGET."""
    state = ctx.obj or {}
    if not state.get("no_banner"):
        print_banner(console)

    try:
        config = load_config(
            profile,
            overrides={
                "active": active,
                "output_dir": output,
                "formats": fmt,
                "concurrency": concurrency,
            },
            config_file=config_file,
        )
    except ValueError as exc:
        console.print(f"[red]Configuration error:[/] {exc}")
        raise typer.Exit(code=2) from exc

    if config.active and not yes:
        if sys.stdin.isatty():
            confirmed = typer.confirm(
                "Active scanning sends traffic directly to the target. "
                "Do you confirm you are authorized to test it?",
                default=False,
            )
            if not confirmed:
                raise typer.Abort()
        else:
            console.print(
                "[red]Active scan requires explicit authorization.[/] "
                "Re-run with [bold]--yes[/] to confirm you are authorized."
            )
            raise typer.Exit(code=2)

    parsed = Target.parse(target)
    result = asyncio.run(ReconEngine(config).run(parsed))

    out_dir = config.output_dir / f"{_slug(parsed.host)}_{datetime.now():%Y%m%d-%H%M%S}"
    written: list[Path] = []
    for fmt_name in config.formats:
        reporter = get_reporter(fmt_name)
        if reporter is None:
            console.print(
                f"[yellow]Skipping format '{fmt_name}'[/] "
                f"(available: {', '.join(available_formats())})"
            )
            continue
        path = reporter.write(result, out_dir / f"reconaut-report.{reporter.extension}")
        written.append(path)

    console.print(_summary_table(result))
    if written:
        console.print("\n[bold]Reports written:[/]")
        for path in written:
            console.print(f"  • {path}")


@app.command("check-tools")
def check_tools() -> None:
    """Report which external recon tools are installed (and how to install the rest)."""
    statuses = detect_all(probe_version=True)
    table = Table(title="External tool availability", title_style="bold cyan")
    table.add_column("Category", style="dim")
    table.add_column("Tool")
    table.add_column("Status", justify="center")
    table.add_column("Version / install hint", overflow="fold")

    for status in sorted(statuses, key=lambda s: (s.tool.category.value, s.tool.name)):
        if status.available:
            mark = "[green]✓ installed[/]"
            detail = status.version or status.path or ""
        else:
            mark = "[red]✗ missing[/]"
            detail = f"[dim]{status.tool.install_hint}[/]"
        table.add_row(status.tool.category.value, status.tool.name, mark, detail)

    console.print(table)
    available = sum(1 for s in statuses if s.available)
    console.print(
        f"\n[bold]{available}[/]/{len(statuses)} tools available. "
        "[dim]reconaut still runs without them via its native (pure-Python) modules.[/]"
    )


@app.command("list-modules")
def list_modules() -> None:
    """List the reconnaissance modules registered in this build."""
    load_builtin_modules()
    modules = sorted(iter_modules(), key=lambda m: (m.phase.value, m.name))
    if not modules:
        console.print("[yellow]No modules registered yet.[/] (Native modules arrive in Phase 1.)")
        return
    table = Table(title="Registered modules", title_style="bold cyan")
    table.add_column("Module")
    table.add_column("Phase", style="dim")
    table.add_column("Type", justify="center")
    table.add_column("Tool", style="dim")
    table.add_column("Description", overflow="fold")
    for module in modules:
        kind = "[yellow]active[/]" if module.is_active else "[green]passive[/]"
        table.add_row(
            module.name,
            phase_label(module.phase),
            kind,
            module.tool_name or "native",
            module.description,
        )
    console.print(table)


@app.command("list-profiles")
def list_profiles() -> None:
    """Show the built-in scan profiles and the phases they enable."""
    table = Table(title="Scan profiles", title_style="bold cyan")
    table.add_column("Profile")
    table.add_column("Phases", overflow="fold")
    table.add_column("Notes", style="dim")
    for name, overrides in PROFILES.items():
        phases = ", ".join(phase_label(p) for p in overrides.get("enabled_phases", []))
        notes = []
        if overrides.get("enable_vuln"):
            notes.append("nuclei enabled")
        notes.append(f"ports={overrides.get('ports', 'top-1000')}")
        default = " [bold](default)[/]" if name == DEFAULT_PROFILE else ""
        table.add_row(f"{name}{default}", phases, "; ".join(notes))
    console.print(table)


if __name__ == "__main__":
    app()
