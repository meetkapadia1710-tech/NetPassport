import asyncio
from typing import Annotated

import typer
from rich.console import Console
from rich.progress import Progress
from rich.table import Table
from rich.text import Text

from netpassport.app_wire import normalize_zone
from netpassport.models import CheckEntry
from netpassport.scan import scan_probe
from netpassport.transport import ProbeTarget
from netpassport.upload_preview import ASN_DISCLOSURE, build_asn_upload_payload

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
    preview_upload: Annotated[
        bool, typer.Option(help="Show the ASN portion of the upload consent preview.")
    ] = False,
    dns_zone: Annotated[
        str | None,
        typer.Option(help="DNS test zone you own and have configured on the probe."),
    ] = None,
) -> None:
    """Run the network checks and display a report."""
    try:
        target = ProbeTarget.from_host(probe, config_port)
    except ValueError as error:
        raise typer.BadParameter(str(error), param_hint="--probe") from None
    if dns_zone is not None:
        try:
            dns_zone = normalize_zone(dns_zone)
        except ValueError as error:
            raise typer.BadParameter(str(error), param_hint="--dns-zone") from None

    console = Console()
    with Progress(console=console, transient=True) as progress:
        task = progress.add_task("Scanning", total=None)

        def on_result(result: CheckEntry) -> None:
            progress.update(task, advance=1, description=f"Finished {result.name}")

        report = asyncio.run(scan_probe(target, on_result, dns_zone=dns_zone))
    if report.assessment is not None:
        console.print(f"Network score: {report.assessment.score}/100")
        for verdict in report.assessment.verdicts:
            console.print(
                Text(f"{verdict.label}: {verdict.status}\n  {verdict.reason}")
            )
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
            Text(details),
        )
    console.print(table)
    if preview_upload:
        console.print("ASN upload consent preview")
        console.print(ASN_DISCLOSURE)
        console.print_json(data=build_asn_upload_payload(report))


def main() -> None:
    app()
