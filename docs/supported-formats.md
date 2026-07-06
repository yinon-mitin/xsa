# Supported Formats

Implementation is phased. Current implemented parsing includes Base64 payloads,
mixed plaintext share-link payloads, VLESS, VMess JSON links, Trojan,
Shadowsocks, and Xray JSON outbounds for proxy/action classification. The target
surface includes:

- HTTP and HTTPS subscription URLs;
- local files and stdin;
- raw JSON, JSON arrays, JSON Lines, and Xray JSON;
- Base64, URL-safe Base64, missing-padding Base64, and bounded nested Base64;
- plaintext and mixed share-link lists;
- `vless://`, `vmess://`, `trojan://`, `ss://`, `socks://`;
- practical HTTP proxy links;
- identifiable WireGuard links or JSON;
- local Happ encrypted links: `crypt`, `crypt2`, `crypt3`, `crypt4`, `crypt5`.
