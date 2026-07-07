# `xsa config build`

Purpose: build generated Xray client configurations.

```bash
xsa config build proxies.txt \
  --per-server \
  --include-sensitive \
  --yes \
  --output-dir /tmp/xsa-client-configs
```

Generated configs are not original subscription JSON unless the source supplied
identical client JSON. They contain credentials and require
`--include-sensitive`.

