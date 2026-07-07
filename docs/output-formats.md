# Output Formats

| Output | Human-readable | Credentials | Best for |
|---|---:|---|---|
| Markdown report | Yes | Redacted | Manual review |
| JSON report | Partly | Redacted | Automation |
| JSONL link report | No | Redacted | Large line-delimited files |
| CSV | Partly | Redacted | Spreadsheet-style summaries |
| Parquet | No | Redacted | Analytical pipelines when optional dependency is available |
| Raw source export | No | Included | Authorized forensic/local inspection |
| Reconstructed JSON/YAML | No | Included | Local config inspection and validation |
| Generated client config | No | Included | Local validation/testing |

## Markdown

Default report format for `xsa inspect`, `xsa quick`, and `xsa inspect-links`.
It is intended for humans and redacts credentials.

## JSON

Machine-readable report for automation. It is still report-safe and redacted.

## JSONL

Available for `xsa inspect-links`. Each output line corresponds to one input
line. This is useful for large proxy-link files.

## CSV And Parquet

Flattened analytical exports for `inspect-links`. Nested unknown fields remain
available in JSON/JSONL, not CSV.

## Raw Source Artifacts

Created with `xsa raw export`. These files may contain subscription responses,
source links, credentials, keys, and tokens. They require `--include-sensitive`.

## Reconstructed Configs

Reconstructed JSON/YAML is generated from available compact link fields. It is
not original client JSON unless the source provided original JSON.

## Generated Client Configs

Generated configs add local defaults needed for validation/testing. The manifest
documents that they are generated.

