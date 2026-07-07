# Five-Minute Quick Start

This guide uses safe placeholder inputs. Replace them with subscriptions or
files you own or are explicitly authorized to inspect.

## Workflow A: One Subscription URL

```bash
xsa inspect "https://example.com/subscription-token"
```

What happens:

- `xsa` fetches the exact URL you provided.
- It detects whether the response is JSON, Base64, proxy links, or mixed text.
- It parses supported configurations and writes a redacted Markdown report.
- It does not run TCP checks, TLS checks, proxy tunnel tests, or raw exports.

Default output: `xsa-report.md` unless `--output` is supplied.

## Workflow B: File With One VLESS Link Per Line

```bash
xsa inspect-links proxies.txt
```

Use this when each non-empty line is a proxy link such as `vless://...`,
`trojan://...`, `vmess://...`, `ss://...`, or `hysteria2://...`.

What happens:

- one line becomes one source observation;
- malformed lines are reported without stopping the whole file;
- credentials are hidden in ordinary reports;
- an aggregate summary is produced.

## Workflow C: File With Subscription URLs

```bash
xsa inspect \
  --input-file subscriptions.txt \
  --input-file-mode subscription-urls
```

This is different from `inspect-links`. A subscription URL file contains URLs
that must be fetched. A proxy-link file already contains configurations.

Use `--input-file-mode subscription-urls` when the file contains one
subscription URL per line.

## Workflow D: Validate Configurations

```bash
xsa inspect-links proxies.txt --validate
```

Validation checks whether generated local client configurations are accepted by
the matching validator.

- VLESS, VMess, Trojan, and compatible Shadowsocks use Xray-core.
- Hysteria 2 requires the official Hysteria binary.
- Validation does not prove that the server is reachable.
- Missing validators are reported as unavailable.

## Workflow E: Passive Enrichment

```bash
xsa inspect "https://example.com/subscription-token" --full
```

At this stage, `--full` enables passive DNS, registry, ASN, and GeoIP-style
enrichment where providers are configured. It does not silently start proxy
clients or perform active proxy tunnel checks.

## Workflow F: Authorized Active Checks

```bash
xsa inspect "https://example.com/subscription-token" \
  --check-reachability \
  --authorized
```

This performs bounded point-in-time checks against endpoints explicitly present
in the supplied input. Authorization is required because the command contacts
remote endpoints.

Important:

- DNS resolution is not proof of availability.
- TCP reachability is not proxy availability.
- Hysteria 2 is QUIC/UDP based; TCP reachability is not meaningful for Hysteria
  availability.
- Active results are point-in-time observations.

## Decision Guide

What do you have?

1. One subscription URL -> `xsa inspect URL`
2. One proxy link per line -> `xsa inspect-links FILE`
3. One subscription URL per line ->
   `xsa inspect --input-file FILE --input-file-mode subscription-urls`
4. Raw JSON/Base64/Hysteria YAML -> `xsa inspect FILE`
5. Need syntax validation -> add `--validate`
6. Need connectivity checks -> add an active-check option and `--authorized`
7. Need unredacted artifacts -> use `xsa raw export --include-sensitive --yes`

Safe first command:

```bash
xsa quick INPUT
```
