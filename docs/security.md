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
