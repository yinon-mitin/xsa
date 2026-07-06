# ADR: Happ Decryption Backend Policy

## Status

Accepted for design; implementation pending legal review.

## Context

Happ encrypted links may require implementation details or assets from existing
projects. Redistribution rights must be compatible with this MIT project before
including any code or material.

## Decision

XSA uses a pluggable `EncryptedLinkDecoder` API and supports pure Python,
optional native helper, optional external executable, or explicitly unavailable
backends. No remote decryption service is permitted.

## Consequences

Initial releases may report the backend as unavailable until legally
distributable implementation details are documented and tested.
