# xray-subscription-analyzer

`xray-subscription-analyzer` (`xsa`) analyzes authorized Xray-compatible
subscription inputs and produces one complete local report from one input.

The project is built around preservation first, normalization second. Unknown
fields, explicit false values, explicit zeroes, empty strings, empty objects,
and empty arrays are retained instead of silently dropped.

## Responsible Use

Use this tool only for subscriptions you own or are explicitly authorized to
inspect. The tool must not be used for subscription discovery, token guessing,
credential brute force, unauthorized access, port-range scanning, adjacent IP
enumeration, vulnerability exploitation, or destructive checks.

## Simple Workflow

```bash
xsa inspect INPUT
xsa inspect INPUT --profile happ
xsa inspect INPUT --full --format json --output report.json
```

Active checks are disabled by default and require `--authorized --check`.

## Professional Workflow

```bash
xsa init
xsa source add
xsa fetch
xsa parse
xsa analyze
xsa report
xsa diff
xsa export
```

The workspace stores canonical files as source of truth and uses SQLite only as
an optional index.

## Supported Formats

Planned supported inputs include HTTP(S) subscription URLs, local files, stdin,
raw JSON, JSON arrays, JSON Lines, Xray JSON, Base64 variants, mixed share-link
payloads, `vless://`, `vmess://`, `trojan://`, `ss://`, `socks://`, practical
HTTP proxy links, identifiable WireGuard values, and local Happ encrypted links.

## Installation

```bash
python -m pip install -e ".[dev]"
xsa doctor
```

## Request Profiles

Built-in profile records are data-driven and conservative. Exact Happ and INCY
request characteristics must be verified from authorized captures. For local
development acceptance testing, set only the variable name below; do not commit
its value:

```bash
export XSA_TEST_SUBSCRIPTION_URL="..."
```

## Happ Encrypted Links

Encrypted Happ link support is local-only. The project will not send encrypted
or decrypted values to remote decryption services. Redistribution rights for any
implementation detail must be documented before inclusion.

## Limitations

Client configurations reveal only client-visible values. Hidden server-side
logic cannot be reconstructed reliably, REALITY private keys cannot be recovered,
share links often omit full client policy, GeoIP is approximate, registry country
is not physical server location, active measurements are point-in-time, and
multiple endpoints do not prove a balancer.

## Development

```bash
ruff format --check .
ruff check .
mypy src
pytest
```

Use conventional commits and semantic versioning.

## License

MIT. See [LICENSE](LICENSE).
