# ADR 0001: Layered Preservation-First Architecture

## Status

Accepted

## Context

Xray subscriptions and wrapper applications expose fields that change over time.
Dropped unknown fields would make historical analysis and compatibility testing
untrustworthy.

## Decision

XSA separates source loading, fetching, detection, decoding, parsing,
normalization, enrichment, checking, storage, analysis, and reporting. Parsers
preserve source-faithful structures and unknown fields before normalization.

## Consequences

The data model is more verbose, but future fields remain available and reports
can distinguish fact, inference, and missing data.
