# Recipe: Run Passive Enrichment

Goal: add passive DNS, registry, ASN, and GeoIP-style data.

```bash
xsa inspect "https://example.com/subscription-token" --full
```

This does not start proxy tunnel checks. Provider failures are reported as
structured errors where possible.

