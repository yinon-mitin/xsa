# ADR 0002: No Hidden Network Requests

## Status

Accepted

## Context

Subscriptions contain credentials and infrastructure details. Hidden external
requests would create privacy and safety risks.

## Decision

XSA has no telemetry and performs network activity only for explicit user input,
explicit enrichment, or explicitly authorized checks. Commercial APIs are
optional and disabled by default.

## Consequences

Some enrichment is unavailable without local data or explicit configuration, but
the default behavior remains safe for sensitive local analysis.
