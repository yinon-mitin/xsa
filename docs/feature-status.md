# Feature Status

| Feature | Status | Notes |
|---|---|---|
| VLESS parsing | Working and tested | Share links and Xray JSON paths covered |
| VMess parsing | Supported | Basic share-link support |
| Trojan parsing | Supported | Basic share-link support |
| Shadowsocks parsing | Supported | Basic share-link support |
| Xray JSON parsing | Working and tested | Preserves outbounds, stream settings, MUX, DNS, routing |
| Line-delimited proxy-link files | Working and tested | JSONL/CSV output supported |
| Subscription URL list input | Working | Use `--input-file-mode subscription-urls` |
| Strict preservation diagnostics | Working | Strongest for parsed structured fields |
| Xray validation | Working | Requires local Xray-core |
| Hysteria 2 URI parsing | Beta | `hysteria2://` and `hy2://` |
| Hysteria 2 YAML/JSON parsing | Beta | Local client config parsing |
| Hysteria 2 reconstructed YAML export | Beta | Sensitive export only |
| Hysteria 2 validation | Requires external binary | Foundation exists; official binary must be installed |
| DNS enrichment | Partially implemented | Structured provider with cache |
| RDAP/ASN/GeoIP enrichment | Partially implemented | Passive only; provider availability varies |
| Reachability checks | Partial | DNS/TCP/TLS checks; requires `--authorized` |
| Protocol-aware Xray proxy check | Not implemented | Planned |
| Protocol-aware Hysteria proxy check | Not implemented | Planned |
| WHOIS fallback | Not implemented | Planned after RDAP hardening |
| Workspace history | Not implemented | Workspace skeleton exists |
| Happ encrypted links | Not implemented | ADR and third-party notes exist |

