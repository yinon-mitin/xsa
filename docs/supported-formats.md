# Supported Formats

Implementation is phased. Current implemented parsing includes Base64 payloads,
mixed plaintext share-link payloads, line-delimited proxy-link files, VLESS,
VMess JSON links, Trojan, Shadowsocks, Hysteria 2 URI links, Hysteria 2 YAML/JSON
client configs, and Xray JSON outbounds for proxy/action classification. The
target surface includes:

- HTTP and HTTPS subscription URLs;
- local files and stdin;
- raw JSON, JSON arrays, JSON Lines, and Xray JSON;
- Base64, URL-safe Base64, missing-padding Base64, and bounded nested Base64;
- plaintext and mixed share-link lists;
- `vless://`, `vmess://`, `trojan://`, `ss://`, `socks://`;
- `hysteria2://` and `hy2://`;
- reserved Hysteria realm schemes: `hysteria2+realm://` and
  `hysteria2+realm+http://`;
- practical HTTP proxy links;
- identifiable WireGuard links or JSON;
- local Happ encrypted links: `crypt`, `crypt2`, `crypt3`, `crypt4`, `crypt5`.

## Hysteria 2

Hysteria 2 is represented as a distinct protocol family. It is not mapped to
Xray `streamSettings`, REALITY, XHTTP, gRPC, or Xray MUX. URI parsing preserves
userinfo auth, default-port behavior, multi-port expressions, SNI, `insecure`,
certificate pin presence, obfuscation type and password presence, bandwidth
declarations, unknown query parameters, duplicate query parameters, original
query order, percent encoding, and display names.

Local Hysteria 2 YAML/JSON client configs preserve remote connection settings
separately from local listener modes such as SOCKS5, HTTP, forwarding, and TUN.
Reconstructed YAML exports are labelled reconstructed because URI inputs do not
contain a complete original client configuration.
