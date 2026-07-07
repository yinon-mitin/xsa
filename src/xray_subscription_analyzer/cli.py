"""Command-line interface for XSA."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from xray_subscription_analyzer import __version__
from xray_subscription_analyzer.artifacts import collect_source_artifacts
from xray_subscription_analyzer.batch import inspect_batch_result, write_aggregate_report
from xray_subscription_analyzer.checkers.reachability import check_endpoint
from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.detectors.formats import detect_payload
from xray_subscription_analyzer.enrichers.dns import inspect_hosts_dns
from xray_subscription_analyzer.enrichers.network import inspect_ip_network
from xray_subscription_analyzer.errors import ExitCode, XsaError
from xray_subscription_analyzer.exporters.client_config import build_client_configs
from xray_subscription_analyzer.exporters.hysteria2 import export_hysteria2_configs
from xray_subscription_analyzer.exporters.raw import (
    RawExportMode,
    RawExportResult,
    export_source_artifacts,
    inspect_permissions,
)
from xray_subscription_analyzer.link_files import inspect_link_file
from xray_subscription_analyzer.logging import configure_logging, redact_value
from xray_subscription_analyzer.models import (
    ProtocolValidationResult,
    ValidationContext,
    ValidatorAvailability,
)
from xray_subscription_analyzer.pipeline import inspect_input
from xray_subscription_analyzer.request_profiles import (
    get_profile,
    import_profile_capture,
    list_profiles,
    profile_warnings,
)
from xray_subscription_analyzer.storage.cache import EnrichmentCache
from xray_subscription_analyzer.validators.protocol import (
    ValidatorRegistry,
    validate_configurations,
)
from xray_subscription_analyzer.validators.xray import configured_binaries, validate_config_file

app = typer.Typer(
    name="xsa",
    help="Analyze authorized Xray subscription inputs into complete reports.",
    no_args_is_help=True,
)
profile_app = typer.Typer(help="Manage request profiles.", no_args_is_help=True)
cache_app = typer.Typer(help="Inspect and clear local caches.", no_args_is_help=True)
source_app = typer.Typer(help="Manage workspace subscription sources.", no_args_is_help=True)
dns_app = typer.Typer(help="Inspect DNS data.", no_args_is_help=True)
ip_app = typer.Typer(help="Inspect endpoint infrastructure.", no_args_is_help=True)
endpoint_app = typer.Typer(help="Run authorized endpoint checks.", no_args_is_help=True)
raw_app = typer.Typer(help="Export protected source artifacts.", no_args_is_help=True)
config_app = typer.Typer(help="Build generated Xray client configs.", no_args_is_help=True)
hysteria2_app = typer.Typer(help="Export and validate Hysteria 2 configs.", no_args_is_help=True)
validator_app = typer.Typer(help="Inspect protocol validators.", no_args_is_help=True)
app.add_typer(profile_app, name="profile")
app.add_typer(cache_app, name="cache")
app.add_typer(source_app, name="source")
app.add_typer(dns_app, name="dns")
app.add_typer(ip_app, name="ip")
app.add_typer(endpoint_app, name="endpoint")
app.add_typer(raw_app, name="raw")
app.add_typer(config_app, name="config")
app.add_typer(hysteria2_app, name="hysteria2")
app.add_typer(validator_app, name="validator")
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
    input_file_mode: Annotated[
        str,
        typer.Option(
            "--input-file-mode",
            help="Input-file mode: auto, subscription-urls, proxy-links, or raw-payload.",
        ),
    ] = "auto",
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
    check_reachability: Annotated[
        bool,
        typer.Option("--check-reachability", help="Run authorized DNS/TCP/TLS checks."),
    ] = False,
    check_latency: Annotated[
        bool,
        typer.Option("--check-latency", help="Collect repeated latency samples."),
    ] = False,
    latency_samples: Annotated[int, typer.Option(help="Latency/check sample count.")] = 1,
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
    export_raw: Annotated[
        bool, typer.Option(help="Export raw subscription response beside the report.")
    ] = False,
    export_original_outbounds: Annotated[
        bool, typer.Option(help="Export original outbound JSON beside the report.")
    ] = False,
    export_reconstructed_outbounds: Annotated[
        bool, typer.Option(help="Export reconstructed outbound JSON beside the report.")
    ] = False,
    yes: Annotated[
        bool, typer.Option("--yes", help="Acknowledge sensitive raw/config export warnings.")
    ] = False,
    force: Annotated[bool, typer.Option(help="Overwrite raw/config export output files.")] = False,
    enrich_dns: Annotated[
        bool, typer.Option("--enrich-dns", help="Collect optional DNS enrichment.")
    ] = False,
    enrich_network: Annotated[
        bool, typer.Option("--enrich-network", help="Collect optional RDAP/ASN/GeoIP enrichment.")
    ] = False,
    dns_resolver: Annotated[
        list[str] | None,
        typer.Option("--dns-resolver", help="DNS resolver: system or resolver IP."),
    ] = None,
    compare_dns_resolvers: Annotated[
        bool, typer.Option(help="Compare system, 1.1.1.1, 8.8.8.8, and 9.9.9.9.")
    ] = False,
    no_cache: Annotated[bool, typer.Option("--no-cache", help="Disable enrichment cache.")] = False,
    refresh_cache: Annotated[
        bool, typer.Option("--refresh-cache", help="Refresh enrichment cache entries.")
    ] = False,
    allow_stale_cache: Annotated[
        bool,
        typer.Option("--allow-stale-cache", help="Use stale cache entries when available."),
    ] = False,
    validate_protocols: Annotated[
        bool,
        typer.Option("--validate", help="Run compatible static protocol validators."),
    ] = False,
) -> None:
    """Create one isolated report from one input."""

    configure_logging(verbose=verbose)
    if (check or check_reachability or check_latency) and not authorized:
        console.print("[red]Active checks require --authorized.[/red]")
        raise typer.Exit(ExitCode.USAGE)
    if profile not in {item.name for item in list_profiles()} and profile != "custom":
        console.print(f"[red]Unknown request profile:[/red] {profile}")
        raise typer.Exit(ExitCode.USAGE)
    if output_format not in {"markdown", "json"}:
        console.print("[red]Only markdown and json reports are implemented in this phase.[/red]")
        raise typer.Exit(ExitCode.USAGE)
    if (
        export_raw or export_original_outbounds or export_reconstructed_outbounds
    ) and not include_sensitive:
        console.print("[red]Raw export options require --include-sensitive.[/red]")
        raise typer.Exit(ExitCode.SECURITY)
    try:
        all_inputs = _collect_inspect_inputs(
            input_values or [],
            input_file=input_file,
            stdin=stdin,
            input_file_mode=input_file_mode,
        )
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(ExitCode.USAGE) from exc
    if not all_inputs:
        console.print("[red]No input supplied.[/red]")
        raise typer.Exit(ExitCode.USAGE)
    if offline and any(value.startswith(("http://", "https://")) for value in all_inputs):
        console.print("[red]--offline cannot fetch URL inputs.[/red]")
        raise typer.Exit(ExitCode.USAGE)
    if full:
        enrich_dns = True
        enrich_network = True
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
                enrich_dns=enrich_dns,
                dns_resolvers=dns_resolver or [],
                compare_dns_resolvers=compare_dns_resolvers,
                no_cache=no_cache,
                refresh_cache=refresh_cache,
                allow_stale_cache=allow_stale_cache,
                enrich_network=enrich_network,
                check_reachability=check_reachability or check_latency,
                latency_samples=latency_samples if check_latency else 1,
                validate_protocols=validate_protocols,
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
                enrich_dns=enrich_dns,
                dns_resolvers=dns_resolver or [],
                compare_dns_resolvers=compare_dns_resolvers,
                no_cache=no_cache,
                refresh_cache=refresh_cache,
                allow_stale_cache=allow_stale_cache,
                enrich_network=enrich_network,
                check_reachability=check_reachability or check_latency,
                latency_samples=latency_samples if check_latency else 1,
                validate_protocols=validate_protocols,
            )
        )
    except XsaError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(exc.exit_code) from exc
    if include_sensitive:
        console.print("[yellow]WARNING: Sensitive report output was requested.[/yellow]")
    if debug_fields:
        console.print(f"Field diagnostics: {len(report.field_diagnostics)} records")
    if export_raw or export_original_outbounds or export_reconstructed_outbounds:
        modes: list[RawExportMode] = []
        if export_raw:
            modes.append(RawExportMode.RESPONSE)
        if export_original_outbounds:
            modes.append(RawExportMode.ORIGINAL_OUTBOUNDS)
        if export_reconstructed_outbounds:
            modes.append(RawExportMode.RECONSTRUCTED_OUTBOUNDS)
        for mode in modes:
            raw_dir = target.parent / f"{target.stem}-{mode.value}"
            _run_one_raw_export(
                input_value,
                mode=mode,
                output_dir=raw_dir,
                profile=profile,
                user_agent=user_agent,
                include_sensitive=include_sensitive,
                yes=yes,
                force=force,
            )
    console.print(f"Input: {redact_value(input_value)}")
    console.print(f"Parsed configurations: {len(report.configurations)}")
    console.print(f"Report written: {target}")
    raise typer.Exit(ExitCode.OK)


@app.command("inspect-links")
def inspect_links(
    file: Annotated[Path, typer.Argument(help="Line-delimited proxy-link file.")],
    output_format: Annotated[
        str,
        typer.Option("--format", help="Report format: markdown, json, jsonl, csv, or parquet."),
    ] = "markdown",
    output: Annotated[Path | None, typer.Option(help="Output path.")] = None,
    output_dir: Annotated[Path, typer.Option(help="Output directory.")] = Path("xsa-link-reports"),
    one_report_per_link: Annotated[
        bool, typer.Option("--one-report-per-link", help="Reserved for per-link reports.")
    ] = False,
    aggregate_report: Annotated[
        bool, typer.Option("--aggregate-report", help="Write the aggregate report.")
    ] = True,
    export_reconstructed_outbounds: Annotated[
        bool, typer.Option(help="Reserved for sensitive reconstructed outbound export.")
    ] = False,
    include_sensitive: Annotated[
        bool, typer.Option(help="Required for future sensitive per-link exports.")
    ] = False,
    validate_xray: Annotated[
        bool, typer.Option("--validate-xray", help="Reserved for Xray validation.")
    ] = False,
    validate_protocols: Annotated[
        bool, typer.Option("--validate", help="Run compatible static protocol validators.")
    ] = False,
    debug_fields: Annotated[
        bool,
        typer.Option("--debug-fields", help="Accepted for parity with inspect field diagnostics."),
    ] = False,
    strict_preservation: Annotated[
        bool,
        typer.Option("--strict-preservation", help="Fail if malformed link records are found."),
    ] = False,
    enrich_dns: Annotated[
        bool, typer.Option("--enrich-dns", help="Reserved for DNS enrichment.")
    ] = False,
    enrich_network: Annotated[
        bool, typer.Option("--enrich-network", help="Reserved for network enrichment.")
    ] = False,
    check_reachability: Annotated[
        bool, typer.Option("--check-reachability", help="Reserved for active reachability checks.")
    ] = False,
    check_latency: Annotated[
        bool, typer.Option("--check-latency", help="Reserved for active latency checks.")
    ] = False,
    check_proxy: Annotated[
        bool, typer.Option("--check-proxy", help="Reserved for protocol-aware proxy checks.")
    ] = False,
    authorized: Annotated[
        bool, typer.Option("--authorized", help="Confirm authorization for active checks.")
    ] = False,
    deduplicate: Annotated[
        bool, typer.Option("--deduplicate/--no-deduplicate", help="Mark duplicate relationships.")
    ] = True,
    keep_duplicates: Annotated[
        bool,
        typer.Option("--keep-duplicates/--drop-duplicates", help="Retain duplicate observations."),
    ] = True,
    chunk_size: Annotated[int | None, typer.Option(help="Streaming chunk size hint.")] = None,
    max_concurrency: Annotated[int, typer.Option(help="Reserved concurrency limit.")] = 4,
    continue_on_error: Annotated[
        bool,
        typer.Option(
            "--continue-on-error/--no-continue-on-error", help="Continue after bad lines."
        ),
    ] = True,
    fail_fast: Annotated[
        bool, typer.Option("--fail-fast", help="Abort on first malformed line.")
    ] = False,
    max_detailed_configurations: Annotated[
        int | None, typer.Option("--max-detailed-configurations", help="Markdown detail limit.")
    ] = None,
) -> None:
    """Analyze a local file containing one proxy link per line."""

    active_requested = check_reachability or check_latency or check_proxy
    if active_requested and not authorized:
        console.print("[red]Active checks require --authorized.[/red]")
        raise typer.Exit(ExitCode.USAGE)
    _ = debug_fields
    if export_reconstructed_outbounds and not include_sensitive:
        console.print("[red]Sensitive exports require --include-sensitive.[/red]")
        raise typer.Exit(ExitCode.SECURITY)
    if output_format not in {"markdown", "json", "jsonl", "csv", "parquet"}:
        console.print("[red]Unsupported inspect-links output format.[/red]")
        raise typer.Exit(ExitCode.USAGE)
    if one_report_per_link:
        console.print(
            "[yellow]Per-link reports are not implemented; writing aggregate output.[/yellow]"
        )
    if not aggregate_report:
        console.print("[yellow]Aggregate output remains enabled for this command.[/yellow]")
    if enrich_dns or enrich_network or active_requested or max_concurrency != 4:
        console.print(
            "[yellow]Enrichment and active checks for inspect-links are planned "
            "after the streaming parser slice; parsing/reporting will still run.[/yellow]"
        )
    suffix = {
        "markdown": "md",
        "json": "json",
        "jsonl": "jsonl",
        "csv": "csv",
        "parquet": "parquet",
    }[output_format]
    target = output or output_dir / f"{file.stem}-links.{suffix}"
    try:
        result = inspect_link_file(
            file,
            config=AppConfig(),
            output=target,
            output_format=output_format,
            deduplicate=deduplicate,
            keep_duplicates=keep_duplicates,
            continue_on_error=continue_on_error,
            fail_fast=fail_fast,
            chunk_size=chunk_size,
            max_detailed_configurations=max_detailed_configurations,
            validate_xray=validate_xray,
            validate_protocols=validate_protocols,
        )
    except XsaError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(exc.exit_code) from exc
    console.print(f"Input file: {file}")
    console.print(f"Parsed links: {result.parsed_links}")
    console.print(f"Malformed links: {result.malformed_links}")
    console.print(f"Unsupported links: {result.unsupported_links}")
    console.print(f"Duplicate links: {result.duplicate_links}")
    console.print(f"Report written: {target}")
    if strict_preservation and result.malformed_links:
        raise typer.Exit(ExitCode.VALIDATE)
    raise typer.Exit(ExitCode.OK if result.malformed_links == 0 else ExitCode.PARSE)


def _collect_inspect_inputs(
    arguments: list[str],
    *,
    input_file: Path | None,
    stdin: bool,
    input_file_mode: str = "auto",
) -> list[str]:
    values = [value.strip() for value in arguments if value.strip()]
    if input_file:
        mode = input_file_mode.lower()
        if mode not in {"auto", "subscription-urls", "proxy-links", "raw-payload"}:
            raise ValueError("Unsupported --input-file-mode.")
        if mode in {"proxy-links", "raw-payload"}:
            values.append(str(input_file))
        else:
            values.extend(
                _source_list_lines(input_file, subscription_urls=mode == "subscription-urls")
            )
    if stdin:
        values.extend(line.strip() for line in sys.stdin.read().splitlines() if line.strip())
    return values


def _source_list_lines(path: Path, *, subscription_urls: bool) -> list[str]:
    lines: list[str] = []
    for line_number, raw in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), start=1):
        value = raw.strip()
        if not value or value.startswith("#"):
            continue
        if subscription_urls and not value.startswith(("http://", "https://")):
            raise ValueError(f"Unsupported subscription URL scheme on line {line_number}.")
        lines.append(value)
    return lines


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
    enrich_dns: bool,
    dns_resolvers: list[str],
    compare_dns_resolvers: bool,
    no_cache: bool,
    refresh_cache: bool,
    allow_stale_cache: bool,
    enrich_network: bool,
    check_reachability: bool,
    latency_samples: int,
    validate_protocols: bool,
) -> int:
    try:
        batch = asyncio.run(
            inspect_batch_result(
                inputs,
                profile_name=profile,
                output_dir=output_dir,
                output_format=output_format,
                config=AppConfig(),
                max_concurrency=max(1, max_concurrency),
                user_agent=user_agent,
                debug_fields=debug_fields,
                strict_preservation=strict_preservation,
                enrich_dns=enrich_dns,
                dns_resolvers=dns_resolvers,
                compare_dns_resolvers=compare_dns_resolvers,
                no_cache=no_cache,
                refresh_cache=refresh_cache,
                allow_stale_cache=allow_stale_cache,
                enrich_network=enrich_network,
                check_reachability=check_reachability,
                latency_samples=latency_samples,
                validate_protocols=validate_protocols,
            )
        )
    except XsaError as exc:
        console.print(f"[red]{exc}[/red]")
        return int(exc.exit_code)
    for item in batch.sources:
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
        write_aggregate_report(batch.sources, output_path=aggregate_path)
        console.print(f"Aggregate report written: {aggregate_path}")
    console.print(f"Batch run: {batch.run_id}")
    console.print(f"Batch complete: {batch.succeeded} ok, {batch.failed} failed")
    return batch.exit_status


@raw_app.command("export")
def raw_export(
    input_values: Annotated[
        list[str] | None,
        typer.Argument(help="Authorized URLs, file paths, payloads, or links."),
    ] = None,
    mode: Annotated[RawExportMode, typer.Option(help="Raw export mode.")] = RawExportMode.ALL,
    profile: Annotated[str, typer.Option(help="Request profile name.")] = "generic",
    output_dir: Annotated[Path, typer.Option(help="Raw export output directory.")] = Path(
        "xsa-raw-export"
    ),
    input_file: Annotated[
        Path | None,
        typer.Option(help="Read one input per non-empty line from this file."),
    ] = None,
    stdin: Annotated[
        bool, typer.Option("--stdin", help="Read one input per line from stdin.")
    ] = False,
    include_sensitive: Annotated[
        bool,
        typer.Option(help="Acknowledge that raw exports include credentials."),
    ] = False,
    yes: Annotated[
        bool, typer.Option("--yes", help="Proceed noninteractively after warning.")
    ] = False,
    force: Annotated[bool, typer.Option(help="Overwrite existing export files.")] = False,
    user_agent: Annotated[str | None, typer.Option(help="Override request User-Agent.")] = None,
    stdout: Annotated[
        bool,
        typer.Option("--stdout", help="Write a single raw response to stdout."),
    ] = False,
    verbose: Annotated[bool, typer.Option(help="Increase console logging verbosity.")] = False,
) -> None:
    """Export sensitive raw source artifacts."""

    configure_logging(verbose=verbose)
    values = _collect_inspect_inputs(input_values or [], input_file=input_file, stdin=stdin)
    if not values:
        console.print("[red]No input supplied.[/red]")
        raise typer.Exit(ExitCode.USAGE)
    if stdout and (len(values) != 1 or mode != RawExportMode.RESPONSE):
        console.print("[red]--stdout is only supported for one input with --mode response.[/red]")
        raise typer.Exit(ExitCode.USAGE)
    if stdout:
        if not include_sensitive or not yes:
            console.print("[red]--stdout raw export requires --include-sensitive and --yes.[/red]")
            raise typer.Exit(ExitCode.SECURITY)
        artifacts = asyncio.run(
            collect_source_artifacts(
                values[0],
                profile_name=profile,
                config=AppConfig(),
                user_agent=user_agent,
            )
        )
        sys.stdout.buffer.write(artifacts.payload)
        raise typer.Exit(ExitCode.OK)

    failures = 0
    for index, value in enumerate(values, start=1):
        target_dir = output_dir if len(values) == 1 else output_dir / f"source-{index:03d}"
        try:
            result = _run_one_raw_export(
                value,
                mode=mode,
                output_dir=target_dir,
                profile=profile,
                user_agent=user_agent,
                include_sensitive=include_sensitive,
                yes=yes,
                force=force,
            )
        except XsaError as exc:
            failures += 1
            console.print(f"Source {index}: {redact_value(value)} -> [red]failed[/red]: {exc}")
            continue
        for warning in result.warnings:
            console.print(f"[yellow]Warning:[/yellow] {warning}")
        console.print(f"Source {index}: {redact_value(value)} -> raw export {result.output_dir}")
    raise typer.Exit(ExitCode.SOURCE if failures else ExitCode.OK)


@raw_app.command("inspect-permissions")
def raw_inspect_permissions(path: Path) -> None:
    """Validate raw export file and directory permissions."""

    result = inspect_permissions(path)
    console.print_json(data=result)
    raise typer.Exit(ExitCode.OK if result["ok"] else ExitCode.SECURITY)


@config_app.command("build")
def config_build(
    input_value: Annotated[str, typer.Argument(help="Authorized URL, file, payload, or link.")],
    profile: Annotated[str, typer.Option(help="Request profile name.")] = "generic",
    per_server: Annotated[
        bool, typer.Option("--per-server", help="Write one config per server.")
    ] = False,
    combined: Annotated[
        bool, typer.Option("--combined", help="Write one combined config.")
    ] = False,
    output_dir: Annotated[Path | None, typer.Option(help="Output directory.")] = None,
    output: Annotated[Path | None, typer.Option(help="Combined config output path.")] = None,
    include_sensitive: Annotated[
        bool,
        typer.Option(help="Acknowledge generated configs include credentials."),
    ] = False,
    yes: Annotated[
        bool, typer.Option("--yes", help="Proceed noninteractively after warning.")
    ] = False,
    force: Annotated[bool, typer.Option(help="Overwrite existing generated configs.")] = False,
    user_agent: Annotated[str | None, typer.Option(help="Override request User-Agent.")] = None,
    validate: Annotated[
        bool,
        typer.Option("--validate", help="Validate generated configs with Xray-core."),
    ] = False,
    xray_binary: Annotated[
        list[Path] | None,
        typer.Option("--xray-binary", help="Xray binary path. Can be supplied multiple times."),
    ] = None,
) -> None:
    """Build generated Xray client configurations."""

    try:
        artifacts = asyncio.run(
            collect_source_artifacts(
                input_value,
                profile_name=profile,
                config=AppConfig(),
                user_agent=user_agent,
            )
        )
        result = build_client_configs(
            artifacts,
            include_sensitive=include_sensitive,
            yes=yes,
            per_server=per_server,
            combined=combined,
            output_dir=output_dir,
            output=output,
            force=force,
            config=AppConfig(),
        )
    except XsaError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(exc.exit_code) from exc
    console.print(f"Generated client configs: {len(result.output_paths)}")
    console.print(f"Manifest written: {result.manifest_path}")
    if validate:
        binaries = configured_binaries(xray_binary)
        if not binaries:
            console.print(
                "[yellow]No Xray binary configured or found; validation untested.[/yellow]"
            )
            return
        validation = [
            item
            for path in result.output_paths
            if path.name.endswith(".json")
            for item in validate_config_file(path, binaries=binaries)
        ]
        validation_path = result.manifest_path.parent / "validation.json"
        validation_path.write_text(
            json.dumps([item.__dict__ for item in validation], indent=2),
            encoding="utf-8",
        )
        console.print(f"Validation results written: {validation_path}")


@hysteria2_app.command("export")
def hysteria2_export(
    input_value: Annotated[str, typer.Argument(help="Authorized input containing Hysteria 2.")],
    output_format: Annotated[str, typer.Option("--format", help="Export format: yaml.")] = "yaml",
    profile: Annotated[str, typer.Option(help="Request profile name.")] = "generic",
    output_dir: Annotated[Path, typer.Option(help="Output directory.")] = Path(
        "xsa-hysteria2-configs"
    ),
    include_sensitive: Annotated[
        bool,
        typer.Option(help="Acknowledge generated configs include credentials."),
    ] = False,
    yes: Annotated[
        bool, typer.Option("--yes", help="Proceed noninteractively after warning.")
    ] = False,
    force: Annotated[bool, typer.Option(help="Overwrite existing generated configs.")] = False,
    user_agent: Annotated[str | None, typer.Option(help="Override request User-Agent.")] = None,
) -> None:
    """Export reconstructed Hysteria 2 client configurations."""

    try:
        artifacts = asyncio.run(
            collect_source_artifacts(
                input_value,
                profile_name=profile,
                config=AppConfig(),
                user_agent=user_agent,
            )
        )
        result = export_hysteria2_configs(
            artifacts,
            output_dir=output_dir,
            output_format=output_format,
            include_sensitive=include_sensitive,
            yes=yes,
            force=force,
            config=AppConfig(),
        )
    except XsaError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(exc.exit_code) from exc
    console.print(
        "[yellow]WARNING:[/yellow] reconstructed Hysteria 2 configs may contain credentials. "
        "Do not publish or commit them."
    )
    console.print(f"Hysteria 2 configs: {len(result.files) - 1}")
    console.print(f"Manifest written: {result.manifest_path}")
    raise typer.Exit(ExitCode.OK)


@app.command()
def validate(
    input_value: Annotated[str, typer.Argument(help="Authorized input or generated config path.")],
    protocol: Annotated[
        str | None,
        typer.Option("--protocol", help="Restrict validation to one protocol."),
    ] = None,
    xray_binary: Annotated[
        list[Path] | None,
        typer.Option("--xray-binary", help="Xray binary path. Can be supplied multiple times."),
    ] = None,
    hysteria_binary: Annotated[
        list[Path] | None,
        typer.Option(
            "--hysteria-binary", help="Official Hysteria binary path. Can be supplied repeatedly."
        ),
    ] = None,
) -> None:
    """Validate configurations with compatible protocol validators."""

    if protocol == "xray-config":
        path = Path(input_value)
        binaries = configured_binaries(xray_binary)
        if not binaries:
            console.print(
                "[yellow]No Xray binary configured or found; validation untested.[/yellow]"
            )
            raise typer.Exit(ExitCode.VALIDATE)
        xray_results = validate_config_file(path, binaries=binaries)
        console.print_json(data=[item.__dict__ for item in xray_results])
        raise typer.Exit(
            ExitCode.OK if all(item.valid for item in xray_results) else ExitCode.VALIDATE
        )
    try:
        results = asyncio.run(
            _validate_input_with_registry(
                input_value,
                protocol=protocol,
                hysteria_binary=hysteria_binary,
            )
        )
    except XsaError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(exc.exit_code) from exc
    console.print_json(data=[item.model_dump(mode="json") for item in results])
    if not results:
        raise typer.Exit(ExitCode.VALIDATE)
    raise typer.Exit(
        ExitCode.OK if all(item.state == "valid" for item in results) else ExitCode.VALIDATE
    )


@validator_app.command("list")
def validator_list() -> None:
    """List protocol validators and local availability."""

    registry = ValidatorRegistry(config=AppConfig())
    rows = asyncio.run(_detect_validators(registry))
    table = Table(title="Protocol Validators")
    table.add_column("Protocol")
    table.add_column("Validator")
    table.add_column("Status")
    table.add_column("Version")
    table.add_column("Binary")
    for row in rows:
        table.add_row(
            row.protocol,
            row.name,
            row.status,
            row.version or "unavailable",
            row.binary or "unavailable",
        )
    console.print(table)


@validator_app.command("doctor")
def validator_doctor() -> None:
    """Print protocol validator diagnostics as JSON."""

    registry = ValidatorRegistry(config=AppConfig())
    rows = asyncio.run(_detect_validators(registry))
    console.print_json(data=[row.model_dump(mode="json") for row in rows])


def _run_one_raw_export(
    input_value: str,
    *,
    mode: RawExportMode,
    output_dir: Path,
    profile: str,
    user_agent: str | None,
    include_sensitive: bool,
    yes: bool,
    force: bool,
) -> RawExportResult:
    artifacts = asyncio.run(
        collect_source_artifacts(
            input_value,
            profile_name=profile,
            config=AppConfig(),
            user_agent=user_agent,
        )
    )
    console.print(
        "[yellow]WARNING:[/yellow] raw exports may contain subscription credentials. "
        "Do not publish or commit them."
    )
    return export_source_artifacts(
        artifacts,
        mode=mode,
        output_dir=output_dir,
        include_sensitive=include_sensitive,
        yes=yes,
        force=force,
        config=AppConfig(),
    )


async def _detect_validators(registry: ValidatorRegistry) -> list[ValidatorAvailability]:
    return [await validator.detect() for validator in registry.all_validators()]


async def _validate_input_with_registry(
    input_value: str,
    *,
    protocol: str | None,
    hysteria_binary: list[Path] | None,
) -> list[ProtocolValidationResult]:
    from xray_subscription_analyzer.artifacts import collect_source_artifacts

    config = AppConfig()
    artifacts = await collect_source_artifacts(
        input_value,
        profile_name="generic",
        config=config,
    )
    with tempfile.TemporaryDirectory(prefix="xsa-validate-") as directory_name:
        output = Path(directory_name) / "inspect.json"
        report = await inspect_input(
            input_value,
            profile_name="generic",
            output=output,
            output_format="json",
            config=config,
        )
    registry = ValidatorRegistry(
        config=config,
        hysteria2_binary_paths=hysteria_binary,
        artifacts=artifacts,
    )
    return await validate_configurations(
        report.configurations,
        registry=registry,
        protocol=protocol,
        artifacts=artifacts,
        context=ValidationContext(timeout_seconds=config.validators.hysteria2.timeout_seconds),
    )


@app.command()
def quick(
    input_value: Annotated[
        str | None,
        typer.Argument(help="Subscription URL, proxy-link file, local config, or payload."),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option("--output", help="Markdown report output path. Defaults to /tmp."),
    ] = None,
) -> None:
    """Safest beginner analysis: passive parsing, redacted Markdown, no active checks."""

    if input_value is None:
        console.print("Recommended commands:")
        console.print('  xsa quick "https://example.com/subscription-token"')
        console.print("  xsa quick proxies.txt")
        console.print("  xsa guide")
        raise typer.Exit(ExitCode.OK)
    target = output or Path(tempfile.gettempdir()) / "xsa-quick-report.md"
    source_path = Path(input_value).expanduser()
    try:
        if source_path.exists() and detect_payload(source_path.read_bytes()).detected_type == (
            "line_delimited_proxy_links"
        ):
            result = inspect_link_file(
                source_path,
                config=AppConfig(),
                output=target,
                output_format="markdown",
            )
            console.print("Analysis complete.")
            console.print("Input type: proxy-link file")
            console.print(f"Configurations found: {result.parsed_links}")
            console.print(f"Parsed successfully: {result.parsed_links}")
            console.print(f"Warnings: {result.malformed_links + result.unsupported_links}")
            console.print(f"Report written to: {target}")
            console.print(f"Next: run `xsa inspect-links {source_path.name} --validate`")
        else:
            report = asyncio.run(
                inspect_input(
                    input_value,
                    profile_name="generic",
                    output=target,
                    output_format="markdown",
                    config=AppConfig(),
                )
            )
            console.print("Analysis complete.")
            console.print(f"Input type: {report.source.kind}")
            console.print(f"Configurations found: {len(report.configurations)}")
            console.print(f"Parsed successfully: {len(report.configurations)}")
            console.print(f"Warnings: {len(report.findings)}")
            console.print(f"Report written to: {target}")
            console.print("Next: add `--full` to `xsa inspect` for passive enrichment.")
    except XsaError as exc:
        console.print(f"[red]{exc}[/red]")
        console.print("Next: run `xsa guide` to choose the right command for your input.")
        raise typer.Exit(exc.exit_code) from exc


@app.command()
def examples(topic: str | None = None) -> None:
    """Print safe placeholder examples grouped by task."""

    groups: dict[str, list[str]] = {
        "inspect": [
            'xsa inspect "https://example.com/subscription-token"',
            "xsa inspect ./subscription.json",
            "xsa inspect ./hysteria-client.yaml",
        ],
        "links": [
            "xsa inspect-links proxies.txt",
            "xsa inspect-links proxies.txt --format jsonl --output /tmp/proxies.jsonl",
        ],
        "batch": [
            "xsa inspect --input-file subscriptions.txt --input-file-mode subscription-urls",
            (
                "xsa inspect --input-file subscriptions.txt --input-file-mode "
                "subscription-urls --aggregate-report --output-dir /tmp/xsa-batch"
            ),
        ],
        "validation": [
            "xsa inspect-links proxies.txt --validate",
            "xsa validate proxies.txt",
            "xsa validator list",
        ],
        "security": [
            (
                "xsa raw export proxies.txt --mode source-items --include-sensitive "
                "--yes --output-dir /tmp/xsa-raw"
            ),
            (
                "xsa config build proxies.txt --per-server --include-sensitive "
                "--yes --output-dir /tmp/xsa-client-configs"
            ),
        ],
        "active": [
            (
                'xsa inspect "https://example.com/subscription-token" '
                "--check-reachability --authorized"
            ),
            "xsa endpoint inspect proxy.example.com 443 --authorized",
        ],
        "cache": ["xsa cache status", "xsa cache clear --expired"],
    }
    selected = {topic: groups[topic]} if topic in groups else groups
    for name, commands in selected.items():
        console.print(f"\n{name.title()}:")
        for command in commands:
            console.print(f"  {command}")
    if topic is not None and topic not in groups:
        console.print(f"[yellow]Unknown topic:[/yellow] {topic}")
        raise typer.Exit(ExitCode.USAGE)


@app.command()
def guide() -> None:
    """Print a small command decision guide without executing anything."""

    console.print("What do you have?")
    console.print('1. One subscription URL -> xsa inspect "https://example.com/subscription-token"')
    console.print("2. One proxy link per line -> xsa inspect-links proxies.txt")
    console.print(
        "3. One subscription URL per line -> "
        "xsa inspect --input-file subscriptions.txt --input-file-mode subscription-urls"
    )
    console.print("4. Raw JSON/Base64/Hysteria YAML file -> xsa inspect ./file")
    console.print("5. Need syntax validation -> add --validate")
    console.print("6. Need connectivity checks -> add --check-reachability --authorized")
    console.print("7. Need unredacted artifacts -> use xsa raw export with --include-sensitive")
    console.print("\nSafe first command: xsa quick INPUT")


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
def dns_inspect(
    host: str,
    dns_resolver: Annotated[
        list[str] | None,
        typer.Option("--dns-resolver", help="DNS resolver: system or resolver IP."),
    ] = None,
    compare_dns_resolvers: Annotated[
        bool, typer.Option(help="Compare system, 1.1.1.1, 8.8.8.8, and 9.9.9.9.")
    ] = False,
    no_cache: Annotated[bool, typer.Option("--no-cache", help="Disable enrichment cache.")] = False,
    refresh_cache: Annotated[
        bool, typer.Option("--refresh-cache", help="Refresh enrichment cache entries.")
    ] = False,
    allow_stale_cache: Annotated[
        bool,
        typer.Option("--allow-stale-cache", help="Use stale cache entries when available."),
    ] = False,
) -> None:
    """Inspect DNS records for a host."""

    resolvers = dns_resolver or []
    if compare_dns_resolvers and not resolvers:
        resolvers = ["system", "1.1.1.1", "8.8.8.8", "9.9.9.9"]
    config = AppConfig()
    result = inspect_hosts_dns(
        [host],
        resolver_specs=resolvers or ["system"],
        cache=None if no_cache else EnrichmentCache(config.cache.path),
        no_cache=no_cache,
        refresh_cache=refresh_cache,
        allow_stale_cache=allow_stale_cache,
        negative_ttl_seconds=config.cache.dns_negative_ttl_seconds,
    )[0]
    console.print_json(data=result.model_dump(mode="json"))


@ip_app.command("inspect")
def ip_inspect(
    ip: str,
    no_cache: Annotated[bool, typer.Option("--no-cache", help="Disable enrichment cache.")] = False,
    refresh_cache: Annotated[
        bool, typer.Option("--refresh-cache", help="Refresh enrichment cache entries.")
    ] = False,
    allow_stale_cache: Annotated[
        bool,
        typer.Option("--allow-stale-cache", help="Use stale cache entries when available."),
    ] = False,
) -> None:
    """Inspect passive infrastructure data for a public IP."""

    config = AppConfig()
    try:
        result = asyncio.run(
            inspect_ip_network(
                ip,
                config=config,
                cache=None if no_cache else EnrichmentCache(config.cache.path),
                no_cache=no_cache,
                refresh_cache=refresh_cache,
                allow_stale_cache=allow_stale_cache,
            )
        )
    except XsaError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(exc.exit_code) from exc
    console.print_json(data=result.model_dump(mode="json"))


@endpoint_app.command("inspect")
def endpoint_inspect(
    host: str,
    port: int,
    authorized: Annotated[
        bool,
        typer.Option("--authorized", help="Confirm authorization for this endpoint check."),
    ] = False,
    check_tls: Annotated[bool, typer.Option(help="Attempt a TLS handshake.")] = False,
    latency_samples: Annotated[int, typer.Option(help="Latency/check sample count.")] = 1,
) -> None:
    """Run authorized DNS/TCP/TLS checks against one explicit endpoint."""

    if not authorized:
        console.print("[red]Endpoint checks require --authorized.[/red]")
        raise typer.Exit(ExitCode.USAGE)
    result = asyncio.run(
        check_endpoint(
            host,
            port,
            samples=max(1, latency_samples),
            timeout=AppConfig().limits.request_timeout_seconds,
            check_tls=check_tls,
        )
    )
    console.print_json(data=result.model_dump(mode="json"))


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
def cache_status(
    verbose: Annotated[
        bool, typer.Option("--verbose", help="Include provider/status breakdown.")
    ] = False,
) -> None:
    """Show cache status."""

    try:
        console.print_json(data=EnrichmentCache(AppConfig().cache.path).status(verbose=verbose))
    except XsaError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(exc.exit_code) from exc


@cache_app.command("clear")
def cache_clear(
    provider: Annotated[str | None, typer.Option(help="Clear one provider.")] = None,
    query_type: Annotated[str | None, typer.Option(help="Clear one query type.")] = None,
    expired: Annotated[bool, typer.Option("--expired", help="Clear only expired entries.")] = False,
) -> None:
    """Clear local caches."""

    try:
        deleted = EnrichmentCache(AppConfig().cache.path).clear(
            provider=provider,
            query_type=query_type,
            expired_only=expired,
        )
    except XsaError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(exc.exit_code) from exc
    console.print(f"Deleted cache entries: {deleted}")


@cache_app.command("vacuum")
def cache_vacuum() -> None:
    """Compact the local cache database."""

    try:
        EnrichmentCache(AppConfig().cache.path).vacuum()
    except XsaError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(exc.exit_code) from exc
    console.print("Cache vacuum complete.")


@cache_app.command("doctor")
def cache_doctor() -> None:
    """Check cache database integrity and schema compatibility."""

    try:
        result = EnrichmentCache(AppConfig().cache.path).doctor()
    except XsaError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(exc.exit_code) from exc
    console.print_json(data=result)
    raise typer.Exit(ExitCode.OK if result["ok"] else ExitCode.STORAGE)
