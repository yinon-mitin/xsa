# Architecture

XSA is a layered local analysis application. Data flows from explicit user input
through isolated stages:

1. source classification and loading;
2. bounded fetching;
3. deterministic detection;
4. bounded decoding and optional local decryption;
5. parser registry;
6. normalization;
7. enrichment;
8. validation and authorized checks;
9. correlation and storage;
10. report and export rendering.

Dependency direction is inward toward canonical models. CLI, storage, and
renderers depend on pipeline services; parsers do not depend on CLI, report
rendering, storage, or enrichment providers.

## Module Boundaries

- `models`: canonical data, evidence, provenance, and preservation contracts.
- `fetchers`: bounded HTTP loading and redirect policy.
- `request_profiles`: versioned request-profile registry.
- `detectors`: layered format identification.
- `decoders`: Base64 and wrapper decoding.
- `decryptors`: local encrypted-link backends.
- `parsers`: Xray JSON and share-link parser registry.
- `normalizers`: common protocol and transport model.
- `validators`: static and Xray-core validation.
- `enrichers`: DNS, RDAP, ASN, and Geo providers.
- `checkers`: explicitly authorized reachability measurements.
- `analyzers`: routing, balancer, transport, and anomaly analysis.
- `correlation`: graph generation.
- `storage`: file-based canonical workspace plus SQLite index.
- `exporters`: Markdown, JSON, HTML, CSV, JSON Lines, and Parquet exports.
- `security`: SSRF, redaction, safe filenames, and subprocess hardening.

## Dependency Graph

```text
cli -> pipeline -> detectors/decoders/parsers/normalizers/analyzers/exporters
pipeline -> fetchers/enrichers/checkers/validators/storage
all layers -> models/errors/logging/config
parsers -> models
exporters -> models
storage -> models
security -> config/errors
```

## Repository Tree

```text
xray-subscription-analyzer/
├── .github/
├── docs/
│   ├── adr/
│   └── third-party/
├── examples/
│   └── sanitized-subscriptions/
├── src/
│   └── xray_subscription_analyzer/
│       ├── models/
│       ├── fetchers/
│       ├── request_profiles/
│       ├── detectors/
│       ├── decoders/
│       ├── decryptors/
│       ├── parsers/
│       ├── normalizers/
│       ├── validators/
│       ├── enrichers/
│       ├── checkers/
│       ├── analyzers/
│       ├── correlation/
│       ├── storage/
│       ├── exporters/
│       └── security/
└── tests/
    ├── unit/
    ├── integration/
    ├── security/
    ├── fixtures/
    └── sanitized_samples/
```
