# Threat Model

XSA processes untrusted subscription content supplied by an authorized user.
Primary risks are credential leakage, SSRF, unsafe redirects, oversized payloads,
decompression bombs, path traversal, unsafe temporary files, command injection,
unbounded recursive decoding, and accidental active scanning.

Security boundaries:

- fetch only explicit user inputs;
- test only endpoints explicitly extracted from those inputs;
- block metadata, link-local, loopback, private-network, Unix-socket, and
  unsupported URL targets by default;
- never invoke subscription content through a shell;
- cap response, decoded, helper, and subprocess output sizes;
- redact logs independently of report sensitivity settings;
- keep telemetry disabled and absent by design.
