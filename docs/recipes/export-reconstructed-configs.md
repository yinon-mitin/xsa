# Recipe: Export Reconstructed Configs

Goal: write generated/reconstructed config artifacts for local inspection.

Warning: reconstructed configs may contain credentials.

Xray-compatible generated configs:

```bash
xsa config build proxies.txt \
  --per-server \
  --include-sensitive \
  --yes \
  --output-dir /tmp/xsa-client-configs
```

Hysteria 2 reconstructed YAML:

```bash
xsa hysteria2 export hy2-links.txt \
  --format yaml \
  --include-sensitive \
  --yes \
  --output-dir /tmp/xsa-hy2
```

Reconstructed output is not original client JSON/YAML unless the source itself
provided that exact structure.

