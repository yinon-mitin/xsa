# Hysteria 2 Compatibility Matrix

This page separates what XSA can parse from what has been verified with the
official Hysteria client. Parser support alone is not validation.

References:

- Hysteria 2 URI scheme: <https://v2.hysteria.network/docs/developers/URI-Scheme/>
- Hysteria 2 full client configuration: <https://v2.hysteria.network/docs/advanced/Full-Client-Config/>

## Support States

- `parsed`: XSA recognizes the field.
- `preserved`: XSA keeps source-faithful structure and unknown values.
- `normalized`: XSA maps the field into typed protocol-specific models.
- `exported`: XSA can include the field in reconstructed Hysteria YAML.
- `officially_validated`: the official Hysteria client accepted the generated
  config in local validation.
- `actively_tested`: an authorized tunnel check exercised the field.
- `experimental`: upstream documents the behavior as experimental or XSA has
  not verified complete semantics.
- `unsupported`: XSA does not claim support beyond detection/preservation.

## Tested Version

Minimum officially tested Hysteria version: not yet established.

Until `xsa validator doctor` reports an installed Hysteria client and validation
passes, all Hysteria fields are at most `parsed`, `preserved`, `normalized`, or
`exported`.

## URI Schemes

| Scheme | XSA state | Official validation state | Notes |
|---|---|---|---|
| `hysteria2://` | parsed, preserved, normalized, exported | not yet officially_validated | Standard compact URI. |
| `hy2://` | parsed, preserved, normalized, exported | not yet officially_validated | Upstream alias for `hysteria2`. |
| `hysteria2+realm://` | parsed, preserved, experimental | unsupported | Realm URI endpoint semantics differ from normal Hysteria endpoints. XSA must not generate runnable configs from incomplete realm semantics. |
| `hysteria2+realm+http://` | parsed, preserved, experimental | unsupported | Plain-HTTP rendezvous mode is reserved until verified with fixtures and official client behavior. |

## URI Fields

| Field | XSA state | Official validation state | Notes |
|---|---|---|---|
| userinfo auth | parsed, preserved, normalized, exported | not yet officially_validated | Stored as `SecretStr`; redacted in normal reports. |
| hostname | parsed, preserved, normalized, exported | not yet officially_validated | Includes IDN and IP literals where Python URL parsing accepts them. |
| omitted port | parsed, preserved, normalized, exported | not yet officially_validated | Effective default is 443 while preserving omission. |
| explicit port | parsed, preserved, normalized, exported | not yet officially_validated | Must be in 1-65535. |
| multi-port expression | parsed, preserved, normalized, exported | not yet officially_validated | Kept as a compact range/list, not expanded. |
| `obfs` | parsed, preserved, normalized, exported | not yet officially_validated | Salamander and Gecko names are preserved. |
| `obfs-password` | parsed, preserved, normalized, exported | not yet officially_validated | Redacted in normal reports/logs. |
| `sni` | parsed, preserved, normalized, exported | not yet officially_validated | Hysteria TLS SNI, not REALITY. |
| `insecure` | parsed, preserved, normalized, exported | not yet officially_validated | URI spec documents `1` and `0`. Other spellings are parser-tolerated but not official URI support. |
| `pinSHA256` | parsed, preserved, normalized, exported | not yet officially_validated | Reported as certificate pin presence, not a public key. |
| unknown query parameters | preserved | unsupported | Kept for fidelity; no behavior is inferred. |
| duplicate query parameters | preserved | unsupported | Kept with original ordering where available. |

## YAML / JSON Client Fields

| Field | XSA state | Official validation state | Notes |
|---|---|---|---|
| `server` | parsed, preserved, normalized | not yet officially_validated | Remote server address or URI. |
| `realm` | preserved, experimental | unsupported | Realm behavior requires official validation before config generation claims. |
| `auth` | parsed, preserved, normalized | not yet officially_validated | Redacted in normal outputs. |
| `tls.sni` | parsed, preserved, normalized | not yet officially_validated | Hysteria TLS SNI. |
| `tls.insecure` | parsed, preserved, normalized | not yet officially_validated | Explicit `false` is preserved. |
| `tls.pinSHA256` | parsed, preserved, normalized | not yet officially_validated | Stored as presence in reports. |
| `tls.ca` | parsed, preserved, normalized | not yet officially_validated | Stored as presence/path, not file contents. |
| `tls.clientCertificate` | parsed, preserved, normalized | not yet officially_validated | Stored as presence/path. |
| `tls.clientKey` | parsed, preserved, normalized | not yet officially_validated | Redacted as sensitive. |
| `transport.type` | parsed, preserved, normalized | not yet officially_validated | Upstream currently documents UDP. |
| `transport.udp.hopInterval` | parsed, preserved, normalized | not yet officially_validated | Fixed port-hop interval. |
| `transport.udp.minHopInterval` | parsed, preserved, normalized | not yet officially_validated | Random interval lower bound. |
| `transport.udp.maxHopInterval` | parsed, preserved, normalized | not yet officially_validated | Random interval upper bound. |
| `obfs.type` | parsed, preserved, normalized | not yet officially_validated | Salamander supported upstream; Gecko documented experimental upstream. |
| `obfs.salamander.password` | preserved | not yet officially_validated | Current parser also supports simplified `obfs.password`; type-selector extraction is planned. |
| `obfs.gecko.password` | preserved, experimental | not yet officially_validated | Gecko is experimental upstream. |
| `obfs.gecko.minPacketSize` | preserved, experimental | not yet officially_validated | Planned normalized extraction. |
| `obfs.gecko.maxPacketSize` | preserved, experimental | not yet officially_validated | Planned normalized extraction. |
| `quic.*` | parsed, preserved, normalized | not yet officially_validated | Includes windows, timeouts, PMTU flag, and QUIC sockopts. |
| `congestion.type` | parsed, preserved, normalized | not yet officially_validated | BBR/Reno values preserved; no performance claim. |
| `congestion.bbrProfile` | preserved | not yet officially_validated | Current parser normalizes `bbr.profile`; `bbrProfile` normalization is planned. |
| `bandwidth.up` | parsed, preserved, normalized | not yet officially_validated | Original units retained; bps parsed where unambiguous. |
| `bandwidth.down` | parsed, preserved, normalized | not yet officially_validated | Configured bandwidth is not measured throughput. |
| `fastOpen` | parsed, preserved, normalized | not yet officially_validated | Explicit `false` is preserved. |
| `lazy` | parsed, preserved, normalized | not yet officially_validated | Explicit `false` is preserved. |
| `resolver` | parsed, preserved, normalized | not yet officially_validated | Nested resolver behavior preserved but not interpreted deeply. |
| `socks5` | parsed, preserved | not yet officially_validated | Local listener policy, not remote endpoint transport. |
| `http` | parsed, preserved | not yet officially_validated | Local listener policy. |
| `tcpForwarding` | parsed, preserved | not yet officially_validated | Local forwarding policy. |
| `udpForwarding` | parsed, preserved | not yet officially_validated | Local forwarding policy. |
| `tcpTProxy` | parsed, preserved | not yet officially_validated | Local Linux policy. |
| `udpTProxy` | parsed, preserved | not yet officially_validated | Local Linux policy. |
| `tcpRedirect` | parsed, preserved | not yet officially_validated | Local Linux policy. |
| `tun` | parsed, preserved | not yet officially_validated | Local client mode, not a remote endpoint. |
| unknown fields | preserved | unsupported | Kept under unknown/extension structures. |

## Unavailable Features

- Official Hysteria binary validation is not complete until a real binary is
  discovered and validation results are recorded.
- Protocol-aware Hysteria tunnel checks are not complete until a real official
  client performs an authorized request through a local proxy listener.
- TCP reachability is not Hysteria protocol availability.
- Realm-mode runnable config generation is unsupported until verified with
  official behavior and sanitized fixtures.
