"""Startup banner and the legal/ethical-use disclaimer.

Printing the disclaimer on every run is deliberate: a reconnaissance tool can be
intrusive, and making authorization explicit is both good practice and a useful
signal of intent.
"""

from __future__ import annotations

from rich.align import Align
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

from reconaut import __version__

_ART = r"""
                                         __
  _ __ ___  ___ ___  _ __   __ _ _   _  / /_
 | '__/ _ \/ __/ _ \| '_ \ / _` | | | || __|
 | | |  __/ (_| (_) | | | | (_| | |_| || |_
 |_|  \___|\___\___/|_| |_|\__,_|\__,_| \__|
"""

TAGLINE = "modular reconnaissance orchestration framework"

DISCLAIMER = (
    "reconaut is intended for [bold]authorized security testing and educational "
    "use only[/bold]. Scanning systems you do not own or lack explicit, written "
    "permission to test may be illegal. You are solely responsible for your use of "
    "this tool and must stay within your engagement's authorized scope."
)


def print_banner(console: Console, *, show_disclaimer: bool = True) -> None:
    """Render the ASCII banner and (optionally) the disclaimer panel."""
    art = Text(_ART, style="bold cyan")
    subtitle = Text.assemble(
        ("reconaut ", "bold white"),
        (f"v{__version__}", "dim"),
        ("  ·  ", "dim"),
        (TAGLINE, "italic cyan"),
    )
    console.print(art)
    console.print(Align.center(subtitle))
    if show_disclaimer:
        console.print(
            Panel(
                DISCLAIMER,
                title="[bold yellow]:warning:  Authorized use only[/bold yellow]",
                border_style="yellow",
                padding=(0, 1),
            )
        )
