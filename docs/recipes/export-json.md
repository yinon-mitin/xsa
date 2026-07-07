# Recipe: Export JSON

Goal: write machine-readable redacted output.

```bash
xsa inspect "https://example.com/subscription-token" \
  --format json \
  --output /tmp/xsa-report.json
```

For large proxy-link files:

```bash
xsa inspect-links proxies.txt --format jsonl --output /tmp/proxies.jsonl
```

