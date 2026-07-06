"""Command-line interface for XSA."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from xray_subscription_analyzer import __version__
from xray_subscription_analyzer.batch import inspect_batch, write_aggregate_report
from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.errors import ExitCode, XsaError
from xray_subscription_analyzer.logging import configure_logging, redact_value
from xray_subscription_analyzer.pipeline import inspect_input
from xray_subscription_analyzer.request_profiles import (
    get_profile,
    import_profile_capture,
    list_profiles,
    profile_warnings,
)

app = typer.Typer(
    name="xsa",
    help="Analyze authorized Xray subscription inputs into complete reports.",
    no_args_is_help=True,
)
profile_app = typer.Typer(help="Manage request profiles.", no_args_is_help=True)
cache_app = typer.Typer(help="Inspect and clear local caches.", no_args_is_help=True)
source_app = typer.Typer(help="Manage workspace subscription sources.", no_args_is_help=True)
dns_app = typer.Typer(help="Inspect DNS data.", no_args_is_help=True)
app.add_typer(profile_app, name="profile")
app.add_typer(cache_app, name="cache")
app.add_typer(source_app, name="source")
app.add_typer(dns_app, name="dns")
console = Console()


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"xray-subscription-analyzer {__version__}")
        raise typer.Exit(ExitCode.OK)


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, help="Show version and exit."),
    ] = False,
) -> None:
    """Entrypoint callback."""


@app.command()
def inspect(
    input_values: Annotated[
        list[str] | None,
        typer.Argument(help="Authorized URLs, file paths, payloads, or links."),
    ] = None,
    profile: Annotated[str, typer.Option(help="Request profile name.")] = "generic",
    output_format: Annotated[
        str,
        typer.Option("--format", help="Report format: markdown, json, or html."),
    ] = "markdown",
    output: Annotated[Path | None, typer.Option(help="Report output path.")] = None,
    output_dir: Annotated[Path, typer.Option(help="Batch report output directory.")] = Path(
        "xsa-reports"
    ),
    input_file: Annotated[
        Path | None,
        typer.Option(help="Read one input per non-empty line from this file."),
    ] = None,
    stdin: Annotated[
        bool, typer.Option("--stdin", help="Read one input per line from stdin.")
    ] = False,
    aggregate_report: Annotated[
        bool,
        typer.Option(help="Write an aggregate report for batch inputs."),
    ] = False,
    max_concurrency: Annotated[int, typer.Option(help="Maximum concurrent batch inspections.")] = 4,
    full: Annotated[bool, typer.Option(help="Generate a full intelligence report.")] = False,
    offline: Annotated[
        bool, typer.Option(help="Do not perform external network requests.")
    ] = False,
    authorized: Annotated[
        bool, typer.Option(help="Confirm authorization for active checks.")
    ] = False,
    check: Annotated[bool, typer.Option(help="Run active endpoint checks.")] = False,
    user_agent: Annotated[str | None, typer.Option(help="Override request User-Agent.")] = None,
    include_sensitive: Annotated[
        bool,
        typer.Option(help="Include credentials in local report output only."),
    ] = False,
    verbose: Annotated[bool, typer.Option(help="Increase console logging verbosity.")] = False,
    debug_fields: Annotated[
        bool, typer.Option(help="Emit field-preservation diagnostics.")
    ] = False,
    strict_preservation: Annotated[
        bool, typer.Option(help="Fail if field-preservation diagnostics find dropped fields.")
    ] = False,
) -> None:
    """Create one isolated report from one input."""

    configure_logging(verbose=verbose)
    if check and not authorized:
        console.print("[red]Active checks require --authorized.[/red]")
        raise typer.Exit(ExitCode.USAGE)
    if profile not in {item.name for item in list_profiles()} and profile != "custom":
        console.print(f"[red]Unknown request profile:[/red] {profile}")
        raise typer.Exit(ExitCode.USAGE)
    if output_format not in {"markdown", "json"}:
        console.print("[red]Only markdown and json reports are implemented in this phase.[/red]")
        raise typer.Exit(ExitCode.USAGE)
    all_inputs = _collect_inspect_inputs(input_values or [], input_file=input_file, stdin=stdin)
    if not all_inputs:
        console.print("[red]No input supplied.[/red]")
        raise typer.Exit(ExitCode.USAGE)
    if offline and any(value.startswith(("http://", "https://")) for value in all_inputs):
        console.print("[red]--offline cannot fetch URL inputs.[/red]")
        raise typer.Exit(ExitCode.USAGE)
    if len(all_inputs) > 1 or input_file or stdin or aggregate_report:
        raise typer.Exit(
            _run_batch_inspect(
                all_inputs,
                profile=profile,
                output_format=output_format,
                output=output,
                output_dir=output_dir,
                aggregate_report=aggregate_report,
                max_concurrency=max_concurrency,
                user_agent=user_agent,
                debug_fields=debug_fields,
                strict_preservation=strict_preservation,
            )
        )
    input_value = all_inputs[0]
    target = output or Path("xsa-report.md")
    try:
        report = asyncio.run(
            inspect_input(
                input_value,
                profile_name=profile,
                output=target,
                output_format=output_format,
                config=AppConfig(),
                user_agent=user_agent,
                debug_fields=debug_fields,
                strict_preservation=strict_preservation,
            )
        )
    except XsaError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(exc.exit_code) from exc
    if include_sensitive:
        console.print("[yellow]WARNING: Sensitive report output was requested.[/yellow]")
    if debug_fields:
        console.print(f"Field diagnostics: {len(report.field_diagnostics)} records")
    console.print(f"Input: {redact_value(input_value)}")
    console.print(f"Parsed configurations: {len(report.configurations)}")
    console.print(f"Report written: {target}")
    raise typer.Exit(ExitCode.OK)


def _collect_inspect_inputs(
    arguments: list[str],
    *,
    input_file: Path | None,
    stdin: bool,
) -> list[str]:
    values = [value.strip() for value in arguments if value.strip()]
    if input_file:
        values.extend(
            line.strip()
            for line in input_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        )
    if stdin:
        values.extend(line.strip() for line in sys.stdin.read().splitlines() if line.strip())
    return values


def _run_batch_inspect(
    inputs: list[str],
    *,
    profile: str,
    output_format: str,
    output: Path | None,
    output_dir: Path,
    aggregate_report: bool,
    max_concurrency: int,
    user_agent: str | None,
    debug_fields: bool,
    strict_preservation: bool,
) -> int:
    try:
        results = asyncio.run(
            inspect_batch(
                inputs,
                profile_name=profile,
                output_dir=output_dir,
                output_format=output_format,
                config=AppConfig(),
                max_concurrency=max(1, max_concurrency),
                user_agent=user_agent,
                debug_fields=debug_fields,
                strict_preservation=strict_preservation,
            )
        )
    except XsaError as exc:
        console.print(f"[red]{exc}[/red]")
        return int(exc.exit_code)
    failed = [item for item in results if item.error]
    for item in results:
        status = "failed" if item.error else "ok"
        duplicate = (
            f" duplicate-of={item.duplicate_of + 1}" if item.duplicate_of is not None else ""
        )
        report_path = item.output_path or "unavailable"
        console.print(
            f"Source {item.index + 1}: {item.sanitized_source} -> {status}; "
            f"report={report_path}{duplicate}"
        )
        if item.error:
            console.print(f"  [red]{item.error}[/red]")
    if aggregate_report:
        aggregate_path = output or output_dir / (
            "aggregate.json" if output_format == "json" else "aggregate.md"
        )
        write_aggregate_report(results, output_path=aggregate_path)
        console.print(f"Aggregate report written: {aggregate_path}")
    console.print(f"Batch complete: {len(results) - len(failed)} ok, {len(failed)} failed")
    return int(ExitCode.SOURCE if failed else ExitCode.OK)


@app.command()
def quick() -> None:
    """Interactive one-input, one-report loop."""

    console.print(
        "Interactive quick mode will be implemented with the inspection pipeline in Phase 6."
    )
    raise typer.Exit(ExitCode.OK)


@app.command()
def init(
    workspace: Annotated[Path, typer.Option(help="Workspace directory.")] = Path(".xsa-workspace"),
) -> None:
    """Initialize a professional workspace directory."""

    AppConfig(workspace=workspace)
    for relative in [
        "config",
        "data/fetches",
        "data/raw",
        "data/normalized",
        "data/transports",
        "data/policies",
        "data/observations",
        "data/checks",
        "data/enrichments",
        "data/correlation",
        "data/reports",
        "data/exports",
        "state",
        "logs",
    ]:
        (workspace / relative).mkdir(parents=True, exist_ok=True)
    console.print(f"Initialized workspace at {workspace}")


@profile_app.command("list")
def profile_list() -> None:
    """List built-in request profiles."""

    table = Table(title="Request Profiles")
    table.add_column("Name")
    table.add_column("Application")
    table.add_column("Revision")
    table.add_column("Verified")
    table.add_column("Stale")
    for profile in list_profiles():
        table.add_row(
            profile.name,
            profile.application,
            profile.profile_revision,
            profile.verification_date or "unverified",
            "yes" if profile.stale else "no",
        )
    console.print(table)


@profile_app.command("show")
def profile_show(profile: str) -> None:
    """Show a request profile."""

    try:
        item = get_profile(profile)
    except KeyError:
        console.print(f"[red]Unknown request profile:[/red] {profile}")
        raise typer.Exit(ExitCode.USAGE) from None
    console.print_json(data=item.model_dump(mode="json"))
    for warning in profile_warnings(item):
        console.print(f"[yellow]Warning:[/yellow] {warning}")


@profile_app.command("import")
def profile_import(capture: Path) -> None:
    """Import an authorized local request capture."""

    try:
        profile = import_profile_capture(capture)
    except (OSError, ValueError) as exc:
        console.print(f"[red]Profile import failed:[/red] {exc}")
        raise typer.Exit(ExitCode.USAGE) from exc
    console.print(f"Imported request profile: {profile.name}")
    for warning in profile_warnings(profile):
        console.print(f"[yellow]Warning:[/yellow] {warning}")


@profile_app.command("verify")
def profile_verify(profile: str) -> None:
    """Verify a request profile against a controlled endpoint."""

    try:
        item = get_profile(profile)
    except KeyError:
        console.print(f"[red]Unknown request profile:[/red] {profile}")
        raise typer.Exit(ExitCode.USAGE) from None
    console.print(f"Profile: {item.name}")
    console.print("Verification is metadata-based in this phase; no network request was made.")
    warnings = profile_warnings(item)
    if warnings:
        for warning in warnings:
            console.print(f"[yellow]Warning:[/yellow] {warning}")
        raise typer.Exit(ExitCode.VALIDATE)
    console.print("Profile metadata is verified and not stale.")


@app.command()
def doctor() -> None:
    """Check local installation health."""

    console.print(f"xsa version: {__version__}")
    console.print("Python package import: ok")
    console.print("Network access is never required for doctor.")


@app.command()
def decrypt(value: str, show: bool = False) -> None:
    """Decode an encrypted link using a local backend."""

    safe = redact_value(value)
    console.print(f"Happ decryption backend unavailable in Phase 1 for {safe}.")
    if show:
        console.print("No plaintext was produced or persisted.")


@dns_app.command("inspect")
def dns_inspect(host: str) -> None:
    """Inspect DNS records for a host."""

    console.print(f"DNS enrichment is planned for Phase 8: {host}")


@app.command()
def fetch() -> None:
    """Fetch registered workspace sources."""

    console.print("Workspace command 'fetch' is planned for Phase 2.")


@app.command()
def parse() -> None:
    """Parse fetched workspace observations."""

    console.print("Workspace command 'parse' is planned for Phase 3 and Phase 4.")


@app.command()
def analyze() -> None:
    """Analyze normalized workspace configurations."""

    console.print("Workspace command 'analyze' is planned for Phase 7.")


@app.command()
def check() -> None:
    """Run explicitly authorized workspace checks."""

    console.print("Workspace command 'check' is planned for Phase 10.")


@app.command()
def enrich() -> None:
    """Run optional workspace enrichment providers."""

    console.print("Workspace command 'enrich' is planned for Phase 8 and Phase 9.")


@app.command()
def report() -> None:
    """Render workspace reports."""

    console.print("Workspace command 'report' is planned for Phase 6 and Phase 7.")


@app.command()
def diff() -> None:
    """Compare workspace observations."""

    console.print("Workspace command 'diff' is planned for Phase 12.")


@app.command()
def export() -> None:
    """Export workspace data."""

    console.print("Workspace command 'export' is planned for Phase 12.")


@source_app.command("add")
def source_add() -> None:
    """Add a subscription source to the workspace."""

    console.print("Source registration is planned for Phase 12.")


@source_app.command("list")
def source_list() -> None:
    """List workspace sources."""

    console.print("Source listing is planned for Phase 12.")


@source_app.command("remove")
def source_remove() -> None:
    """Remove a subscription source from the workspace."""

    console.print("Source removal is planned for Phase 12.")


@cache_app.command("status")
def cache_status() -> None:
    """Show cache status."""

    console.print("Cache status is planned for Phase 8.")


@cache_app.command("clear")
def cache_clear() -> None:
    """Clear local caches."""

    console.print("Cache clearing is planned for Phase 8.")
