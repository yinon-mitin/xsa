# Command Reference

This reference summarizes commands verified from the current Typer CLI. Use
`xsa COMMAND --help` for exact option syntax.

## `xsa quick INPUT`

Purpose: safest beginner command. It runs passive parsing and writes a redacted
Markdown report, defaulting to `/tmp/xsa-quick-report.md`.

Use it for: first inspection of one subscription URL, local config, raw payload,
or proxy-link file.

Does not: validate configs, run active checks, or export raw credentials.

## `xsa inspect INPUT`

Purpose: inspect one subscription URL, local file, raw payload, Xray JSON, or
Hysteria config.

Important options:

- `--full`: passive DNS/RDAP/ASN/GeoIP-style enrichment where configured.
- `--validate`: static validation with compatible local validators.
- `--check-reachability --authorized`: active reachability checks.
- `--input-file FILE --input-file-mode subscription-urls`: batch subscription URL list.
- `--format markdown|json`: report format.

Security: normal reports are redacted. Raw export options require
`--include-sensitive`.

## `xsa inspect-links FILE`

Purpose: analyze a local file containing one proxy link per line.

Use it for: VLESS/VMess/Trojan/Shadowsocks/Hysteria link lists.

Important options:

- `--format markdown|json|jsonl|csv|parquet`
- `--validate`
- `--deduplicate`
- `--continue-on-error`
- `--fail-fast`

Current limitation: DNS/network enrichment and active checks for this command
are still limited.

## `xsa validate INPUT`

Purpose: statically validate parsed configurations with compatible validators.

Dependencies: Xray-core for Xray-compatible protocols; official Hysteria binary
for Hysteria 2.

Validation does not prove availability.

## `xsa raw export INPUT`

Purpose: write protected raw source artifacts.

Security: may contain credentials. Requires `--include-sensitive`; use `/tmp`
or another private directory.

## `xsa config build INPUT`

Purpose: generate Xray client configurations for local validation or inspection.

Security: generated configs contain credentials and require
`--include-sensitive`.

## `xsa validator list` And `xsa validator doctor`

Purpose: inspect local validator availability and diagnostics. These commands
do not start proxy connections.

## `xsa cache status`, `xsa cache clear`, `xsa cache doctor`

Purpose: inspect or maintain the passive enrichment cache.

## `xsa doctor`

Purpose: basic installation health check. It does not perform network or proxy
checks.

## Planned Or Partial Workspace Commands

Commands such as `fetch`, `parse`, `analyze`, `report`, `diff`, and workspace
`source` management are present as placeholders or partial foundations. See
[feature status](feature-status.md) before relying on them.
