# Recipe: Export Raw Source Lines

Goal: preserve exact source items for authorized local inspection.

Warning: this writes credentials.

```bash
xsa raw export proxies.txt \
  --mode source-items \
  --include-sensitive \
  --yes \
  --output-dir /tmp/xsa-raw
```

Do not commit or publish the output.

