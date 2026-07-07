# Usage

Simple workflow:

```bash
xsa inspect "https://example.com/subscription"
xsa inspect ./subscription.json
xsa inspect "happ://crypt5/..."
```

Professional workspace:

```bash
xsa init
xsa source add
xsa fetch
xsa parse
xsa analyze
xsa report
```

Local development acceptance can use `XSA_TEST_SUBSCRIPTION_URL`; never commit
the variable value, live response, reports, logs, or credentials.

Sensitive raw export:

```bash
xsa raw export INPUT --mode all --include-sensitive --yes --output-dir /tmp/xsa-raw
xsa raw inspect-permissions /tmp/xsa-raw
```

Generated client configuration export:

```bash
xsa config build INPUT --per-server --include-sensitive --yes --output-dir /tmp/xsa-client-configs
```

Hysteria 2 reconstructed client config export:

```bash
xsa hysteria2 export INPUT --format yaml --include-sensitive --yes --output-dir /tmp/xsa-hy2
```

Hysteria 2 URI inputs preserve default port behavior, multi-port expressions,
SNI, obfuscation, QUIC-related tuning, and bandwidth declarations. A generated
YAML file is a reconstructed Hysteria client config, not original client JSON.

Raw exports and generated configs may contain working access credentials. Keep
them outside the repository unless you are using sanitized fixtures.

Passive network enrichment:

```bash
xsa inspect INPUT --full
xsa inspect INPUT --enrich-dns --enrich-network
xsa ip inspect 8.8.8.8
```

GeoIP is local-only by default. XSA does not bundle, download, or license any
GeoIP database. To use a MaxMind-compatible database, configure local paths:

```yaml
geoip:
  enabled: true
  city_database: "/path/to/GeoLite2-City.mmdb"
  asn_database: "/path/to/GeoLite2-ASN.mmdb"
```

GeoIP output is approximate IP geolocation. It is reported separately from
subscription labels, RDAP registration country, and ASN registration country,
and must not be treated as proof of physical server location.
