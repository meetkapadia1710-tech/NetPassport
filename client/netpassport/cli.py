import asyncio
from typing import Annotated

import typer
from rich.console import Console
from rich.progress import Progress
from rich.table import Table

from netpassport.models import CheckEntry
from netpassport.scan import scan_probe
from netpassport.transport import ProbeTarget

app = typer.Typer(help="Measure network capabilities using your own NetPassport probe.")


@app.callback()
def root() -> None:
    """NetPassport network scanner."""


@app.command()
def scan(
    probe: Annotated[str, typer.Option(help="Hostname or IP address of your probe.")],
    config_port: Annotated[
        int | None, typer.Option(min=1, max=65535, help="HTTP port for your probe.")
    ] = None,
) -> None:
    """Run the network checks and display a report."""
    try:
        target = ProbeTarget.from_host(probe, config_port)
    except ValueError as error:
        raise typer.BadParameter(str(error), param_hint="--probe") from None

    console = Console()
    with Progress(console=console, transient=True) as progress:
        task = progress.add_task("Scanning", total=None)

        def on_result(result: CheckEntry) -> None:
            progress.update(task, advance=1, description=f"Finished {result.name}")

        report = asyncio.run(scan_probe(target, on_result))
    table = Table(title="NetPassport scan")
    for label in ("Module", "Check", "Result", "Details"):
        table.add_column(label)
    styles = {"ok": "green", "warn": "yellow", "fail": "red", "skip": "dim"}
    for result in report.checks:
        details = "; ".join(
            f"{name}={value}"
            for name, value in result.value.items()
            if value is not None
        )
        if result.error:
            details = f"{details}; {result.error}" if details else result.error
        table.add_row(
            result.module,
            result.name,
            f"[{styles[result.status]}]{result.status}[/]",
            details,
        )
    console.print(table)


def main() -> None:
    app()
