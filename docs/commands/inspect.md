# `xsa inspect`

Purpose: analyze one input or a batch of subscription URLs.

Use it for:

- one subscription URL;
- local JSON/Base64/Xray/Hysteria config files;
- raw payloads;
- files containing subscription URLs with `--input-file-mode subscription-urls`.

Do not use it for: a file containing one proxy link per line. Use
`xsa inspect-links FILE`.

Examples:

```bash
xsa inspect "https://example.com/subscription-token"
xsa inspect ./subscription.json --format json --output /tmp/report.json
xsa inspect --input-file subscriptions.txt --input-file-mode subscription-urls
```

Important options:

- `--full`: passive enrichment; no active checks.
- `--validate`: static validation with local validators.
- `--check-reachability --authorized`: active endpoint checks.
- `--include-sensitive`: required only for sensitive export options.

Default output: `xsa-report.md` for one input, or `xsa-reports/` for batches.

