# Recipe: Compare Safe Report Output With Raw Output

Goal: understand what normal reports hide.

Safe report:

```bash
xsa inspect-links proxies.txt --output /tmp/safe.md
```

Sensitive raw export:

```bash
xsa raw export proxies.txt \
  --mode source-items \
  --include-sensitive \
  --yes \
  --output-dir /tmp/raw
```

Do not share the raw export.
