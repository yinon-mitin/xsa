# Security

The normal CLI cannot perform active checks unless both `--authorized` and
`--check` are supplied. Even then, checks are bounded to endpoints explicitly
present in the supplied input.

Sensitive reports must display:

```text
WARNING: This report contains access credentials.
Do not publish or commit this file.
```

Logs always redact subscription URLs, token-like query values, UUIDs, passwords,
authorization headers, cookies, decrypted Happ values, raw payloads, and full
credential-bearing proxy links.

For Hysteria 2, ordinary reports and logs also redact userinfo auth, `auth`
query values, `obfs-password`, YAML `auth`, obfuscation passwords, local
SOCKS/HTTP listener credentials, certificate pins, realm tokens, and client key
paths or contents. Hysteria 2 obfuscation is reported as obfuscation, not
encryption.

## Sensitive raw exports

Raw exports intentionally bypass report redaction and are disabled by default.
They require `--include-sensitive` plus explicit confirmation through `--yes`
for noninteractive use. Export directories are created with mode `0700`; files
are created with mode `0600`; existing outputs are not overwritten unless
`--force` is supplied.

The project keeps these representations distinct:

- Raw subscription response: the response body before parsing. For local files
  and inline payloads this is byte-exact; for HTTP responses it is the bounded
  response body as delivered to the application after HTTP client decoding.
- Original source item: the exact item extracted from the decoded subscription,
  such as a share link or JSON item, where the source format permits it.
- Original outbound JSON: an outbound object supplied by an Xray JSON response.
  This is never claimed for share links.
- Reconstructed outbound JSON: a best-effort Xray outbound generated from a
  compact Xray-compatible share link. It is labelled `reconstructed`, not raw or
  original.
- Reconstructed Hysteria 2 client config: a Hysteria YAML config generated from
  a Hysteria URI or config source. It is labelled `reconstructed`, not original.
- Generated client configuration: a validation/use-oriented Xray client config
  built from available data plus documented local defaults.

Raw exports must not be committed, published, added to workspace history, or
used as report-safe data. The normal report path remains redacted even when
raw export commands are available.
