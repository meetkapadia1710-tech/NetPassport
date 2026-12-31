import asyncio
import sqlite3
import sys
from typing import Annotated
from uuid import UUID

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.progress import Progress
from rich.table import Table
from rich.text import Text

from netpassport.app_wire import normalize_zone
from netpassport.history import HistoryStore, PendingUpload, state_path
from netpassport.models import CheckEntry, ScanReport
from netpassport.scan import ProbeMismatch, scan_probe
from netpassport.transport import DEFAULT_PROBE, ProbeTarget
from netpassport.upload import (
    DEFAULT_API,
    api_base,
    build_upload_payload,
    delete_report,
    probe_network_key,
    try_upload,
    validate_public_label,
)
from netpassport.upload_preview import ASN_DISCLOSURE, build_asn_upload_payload

app = typer.Typer(help="Measure network capabilities using your own NetPassport probe.")


@app.callback()
def root() -> None:
    """NetPassport network scanner."""


def upload_scan(
    report: ScanReport,
    store: HistoryStore,
    target: ProbeTarget,
    origin: str,
    label: str | None,
    yes: bool,
    private: bool,
) -> None:
    try:
        asyncio.run(validate_public_label(label))
        shared_key = asyncio.run(probe_network_key(target))
        salt = store.salt()
        payload = build_upload_payload(
            report, shared_key, salt, label, private=private, delete_salt=salt
        )
    except ValidationError:
        raise typer.BadParameter(
            "The scan or label could not be prepared for upload."
        ) from None
    except ValueError as error:
        raise typer.BadParameter(str(error)) from None
    current = PendingUpload(
        report.scan_id, origin, payload.model_dump_json(exclude_none=True)
    )
    queue = [*store.pending(origin), current]
    typer.echo("Upload consent preview")
    typer.echo(ASN_DISCLOSURE)
    if shared_key is None:
        typer.echo("The probe did not supply a shared key. This scan uses its own key.")
    for job in queue:
        typer.echo(f"POST {job.api_url}/v1/scans")
        typer.echo(job.payload)
    if not yes:
        approved = typer.confirm("Upload these scans?", default=False)
        if not sys.stdin.isatty():
            typer.echo()
        if not approved:
            store.decline(report.scan_id)
            typer.echo("Upload declined. No scans sent.")
            return

    store.enqueue(current)
    for job in queue:
        outcome = try_upload(job)
        store.finish(job.scan_id, outcome.status, outcome.report_url, outcome.error)
        if outcome.report_url is not None:
            typer.echo(f"Report: {outcome.report_url}")
        elif outcome.status == "queued":
            typer.echo(f"Queued locally. {outcome.error}")
            break
        else:
            typer.echo(f"Upload rejected. {outcome.error}")


@app.command()
def scan(
    probe: Annotated[
        str,
        typer.Option(
            envvar="NETPASSPORT_PROBE_URL",
            help="Probe URL, hostname, or IP address.",
        ),
    ] = DEFAULT_PROBE,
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
    upload: Annotated[bool, typer.Option(help="Preview and upload this scan.")] = False,
    yes: Annotated[
        bool, typer.Option(help="Confirm upload without an interactive prompt.")
    ] = False,
    api: Annotated[
        str | None,
        typer.Option(
            envvar="NETPASSPORT_API_URL",
            help=(
                "Backend API base URL. Required for a remote probe. "
                f"A local probe uses {DEFAULT_API}."
            ),
        ),
    ] = None,
    label: Annotated[
        str | None, typer.Option(help="Optional public network label.")
    ] = None,
    private_network_key: Annotated[
        bool,
        typer.Option(
            help="Use an installation-specific key instead of joining a crowd group."
        ),
    ] = False,
) -> None:
    """Run the network checks and display a report."""
    try:
        target = ProbeTarget.from_host(probe, config_port)
    except ValueError as error:
        raise typer.BadParameter(str(error), param_hint="--probe") from None
    if api is None:
        if not target.is_loopback:
            raise typer.BadParameter(
                "A remote probe needs the API it was deployed with. Pass --api "
                "https://<app host> or set NETPASSPORT_API_URL.",
                param_hint="--api",
            )
        api = DEFAULT_API
    try:
        origin = api_base(api)
    except ValueError as error:
        raise typer.BadParameter(str(error), param_hint="--api") from None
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

        try:
            report = asyncio.run(
                scan_probe(target, on_result, dns_zone=dns_zone, api_url=origin)
            )
        except ProbeMismatch as error:
            raise typer.BadParameter(str(error), param_hint="--api") from None
    if report.assessment is not None:
        console.print(f"Network score: {report.assessment.score}/100")
        for verdict in report.assessment.verdicts:
            console.print(
                Text(f"{verdict.label}: {verdict.status}\n  {verdict.reason}")
            )
    table = Table(title="NetPassport scan")
    for column in ("Module", "Check", "Result", "Details"):
        table.add_column(column)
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
    if preview_upload and not upload:
        console.print("ASN upload consent preview")
        console.print(ASN_DISCLOSURE)
        console.print_json(data=build_asn_upload_payload(report))
    try:
        store = HistoryStore(state_path())
        store.record(report)
        if upload:
            upload_scan(report, store, target, origin, label, yes, private_network_key)
    except (OSError, sqlite3.Error):
        typer.echo("Local scan history could not be saved.", err=True)
        raise typer.Exit(1) from None


@app.command()
def history(
    limit: Annotated[
        int, typer.Option(min=1, max=500, help="Maximum scans to show.")
    ] = 20,
) -> None:
    """Show recent scans, upload status, and available report links."""
    try:
        items = HistoryStore(state_path()).recent(limit)
    except (OSError, sqlite3.Error):
        typer.echo("Local scan history could not be read.", err=True)
        raise typer.Exit(1) from None
    if not items:
        typer.echo("No scans recorded.")
        return
    for item in items:
        score = f"{item.score}/100" if item.score is not None else "-"
        typer.echo(f"{item.created_at}  {item.status}  {score}  {item.scan_id}")
        if item.report_url is not None:
            typer.echo(f"  {item.report_url}")


@app.command()
def delete(
    scan_id: Annotated[
        UUID, typer.Argument(help="Scan ID shown by `netpassport history`.")
    ],
    yes: Annotated[
        bool, typer.Option(help="Delete without an interactive prompt.")
    ] = False,
) -> None:
    """Permanently delete a report that this installation uploaded."""
    try:
        store = HistoryStore(state_path())
        origin = store.uploaded_to(scan_id)
        if origin is None:
            raise typer.BadParameter(
                "This computer's history has no uploaded report with that scan ID.",
                param_hint="SCAN_ID",
            )
        if not yes and not typer.confirm(
            f"Permanently delete this report from {origin}?", default=False
        ):
            typer.echo("Nothing deleted.")
            return
        error = delete_report(origin, scan_id, store.salt())
        if error is None:
            store.mark_deleted(scan_id)
    except (OSError, sqlite3.Error):
        typer.echo("Local scan history could not be updated.", err=True)
        raise typer.Exit(1) from None
    if error is not None:
        typer.echo(f"Report not deleted. {error}", err=True)
        raise typer.Exit(1)
    typer.echo("Report deleted.")


def main() -> None:
    app()
