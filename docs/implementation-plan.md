# Implementation Plan

The project is implemented in phases while keeping the repository runnable after
each phase.

1. Bootstrap: packaging, CLI skeleton, CI, docs, tests, architecture records.
2. Safe input and fetching: classifier, source loader, HTTP fetcher, limits,
   redirects, SSRF controls, redaction, request profiles.
3. Detection and decoding: JSON, Base64 variants, mixed payloads, diagnostics,
   bounded recursion.
4. Xray parsing: full JSON, proxy links, outbound classification, transports,
   unknown fields.
5. Canonical models: provenance, evidence, normalization, fingerprints,
   deduplication.
6. Simple reports: one input, one readable report, no internal IDs.
7. Full reports: complete metadata, transport structures, evidence, unknowns.
8. DNS and registry enrichment: DNS, PTR, RDAP, WHOIS fallback, caching.
9. ASN and geolocation: local/free providers and disagreement handling.
10. Validation and active checks: static validation, Xray validation, DNS/TCP/TLS
    checks, protocol-aware checks, latency.
11. Happ decryption: licensing assessment, decoder interface, legal backends.
12. Professional workspace: source registry, observations, diffs, exports,
    correlation graph.
13. Hardening and publication: security tests, sanitized examples, release
    workflow, manual report inspection.
