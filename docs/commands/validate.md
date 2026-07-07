# `xsa validate`

Purpose: parse input and run compatible static validators.

```bash
xsa validate proxies.txt
xsa validate proxies.txt --protocol hysteria2
```

Validation checks generated config syntax. It does not prove that a proxy is
reachable or usable.

External dependencies:

- Xray-core for VLESS, VMess, Trojan, and compatible Shadowsocks.
- Official Hysteria binary for Hysteria 2.

Missing validators produce structured `validator_missing` results.

