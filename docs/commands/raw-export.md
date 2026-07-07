# `xsa raw export`

Purpose: write exact or source-faithful sensitive artifacts.

Warning: raw exports may contain working credentials.

```bash
xsa raw export proxies.txt \
  --mode source-items \
  --include-sensitive \
  --yes \
  --output-dir /tmp/xsa-raw
```

Use it only for authorized local inspection. Do not commit the output.

