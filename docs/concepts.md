# Concepts

## Subscription

A subscription is a source that returns one or more proxy configurations. It may
be a URL, file, Base64 payload, JSON document, or list of share links.

## Proxy Configuration

A client-visible set of fields needed to connect to one proxy endpoint. It can
include protocol, address, port, credentials, TLS settings, and transport
settings.

## Protocol

The protocol defines how the proxy client talks to the server, for example
VLESS, VMess, Trojan, Shadowsocks, or Hysteria 2.

## Transport

Transport is the carrier below a protocol, such as TCP, WebSocket, gRPC, XHTTP,
or Hysteria 2 QUIC/UDP. Hysteria 2 is not modeled as an Xray `streamSettings`
transport because its semantics differ.

## TLS, REALITY, And SNI

TLS is encrypted transport security. REALITY is an Xray-visible client-side
security mode. SNI is the hostname sent during TLS-style handshakes. XSA reports
visible client-side fields only; it cannot recover hidden server-side keys.

## MUX And SockOpt

MUX and SockOpt are Xray-specific settings. XSA preserves explicit false,
zero, empty, and unknown values.

## XHTTP And gRPC

XHTTP and gRPC are Xray transport modes. Their nested settings are shown in the
transport section of reports when present.

## Hysteria 2 And QUIC

Hysteria 2 uses QUIC over UDP. TCP reachability is not Hysteria availability.
Hysteria validation requires the official Hysteria binary.

## Validation

Validation asks a local validator, such as Xray-core, whether a generated client
configuration is syntactically accepted. Validation is not a connectivity test.

## Reachability And Proxy Availability

Reachability checks DNS/TCP/TLS observations where applicable. Proxy
availability requires a protocol-aware client request through the proxy. Active
checks require authorization.

## Passive Enrichment

Passive enrichment collects DNS, RDAP, ASN, and GeoIP-style data where
configured. GeoIP is approximate and not proof of physical location.

## Raw Source Item

The exact item extracted from a source, such as one original `vless://` line.
Raw source items may contain credentials.

## Original Outbound

An Xray outbound JSON object that was actually supplied by the source. Share
links do not contain original outbound JSON.

## Reconstructed Outbound

A best-effort Xray outbound generated from a compact share link. It is useful
for validation and inspection but must not be treated as original client JSON.

## Generated Client Config

A complete local client configuration generated for validation or testing. It
contains generated defaults and may contain credentials.

## Redaction

Normal reports hide credentials and sensitive tokens. Sensitive export commands
intentionally bypass report redaction and require `--include-sensitive`.

## Authorization

Authorization means you have permission to fetch, inspect, or actively test the
input and endpoints. Active checks require `--authorized`.
