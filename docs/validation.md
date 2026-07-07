# Validation

Xray-core validation applies only to generated Xray-compatible client
configurations. Hysteria 2 is a separate protocol family and must not be passed
to Xray-core as an Xray transport.

Current behavior:

- Xray share links and Xray JSON can be validated with configured Xray binaries.
- Hysteria 2 link-file entries are not sent to Xray validation.
- Hysteria 2 validation is reported as requiring a Hysteria validator until an
  official Hysteria client provider is configured and implemented.

Future Hysteria validation must use the official Hysteria client binary through
an explicit subprocess argument array, restricted temporary directories,
credential redaction, output limits, and timeout-controlled cleanup.
