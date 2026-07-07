# Recipe: Analyze A File With VLESS Links

Goal: analyze one proxy link per line.

```bash
xsa inspect-links proxies.txt --output /tmp/xsa-links.md
```

Malformed lines are reported without stopping the file. Ordinary reports redact
UUIDs and passwords.

Next step:

```bash
xsa inspect-links proxies.txt --validate
```

