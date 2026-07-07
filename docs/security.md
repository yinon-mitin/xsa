# Security And Privacy

Use `xsa` only with subscriptions, files, and endpoints you own or are
explicitly authorized to inspect.

## Normal Reports Are Redacted

Markdown, JSON, JSONL, CSV, and Parquet reports are intended to hide credentials
by default. They may still contain infrastructure details such as hostnames,
ports, SNI values, ASNs, or approximate GeoIP information.

## Raw Exports Are Sensitive

Warning: raw exports may contain working access credentials.

```bash
xsa raw export proxies.txt \
  --mode source-items \
  --include-sensitive \
  --yes \
  --output-dir /tmp/xsa-raw
```

Do not commit, publish, or share raw exports.

## Sensitive Flags

- `--include-sensitive` acknowledges that output may include credentials.
- `--yes` confirms noninteractive sensitive export.
- `--authorized` confirms permission for active checks.

## Subscription URLs Are Secrets

Subscription URL paths and query strings often contain tokens. Use placeholder
URLs in documentation, issues, and screenshots.

## Active Checks

Active checks contact endpoints extracted from your input. They are disabled by
default and require `--authorized`. Do not use them against endpoints you are
not authorized to test.

## Validation Versus Availability

Validation checks syntax with a local binary. Availability checks contact a
remote endpoint. A valid config may still be unreachable.

## File Permissions

Sensitive raw/config export directories are created with restricted
permissions where supported. Prefer `/tmp` for local experiments and delete
sensitive output when done.

## Local Test Files

Keep local subscription and proxy-link test files out of Git. This repository
ignores `test-files/` for that reason.

