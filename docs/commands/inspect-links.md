# `xsa inspect-links`

Purpose: analyze a local text file where each non-empty line is one proxy link.

Example:

```bash
xsa inspect-links proxies.txt
xsa inspect-links proxies.txt --format jsonl --output /tmp/proxies.jsonl
xsa inspect-links proxies.txt --validate
```

Default behavior:

- continues after malformed lines;
- keeps duplicate observations and marks duplicate relationships;
- writes a redacted aggregate report.

Validation:

- Xray-compatible links use Xray-core when installed.
- Hysteria 2 requires the official Hysteria binary.

Current limitation: enrichment and active checks for `inspect-links` are still
limited compared with `inspect`.

