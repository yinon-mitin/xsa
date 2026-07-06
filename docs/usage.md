# Usage

Simple workflow:

```bash
xsa inspect "https://example.com/subscription"
xsa inspect ./subscription.json
xsa inspect "happ://crypt5/..."
```

Professional workspace:

```bash
xsa init
xsa source add
xsa fetch
xsa parse
xsa analyze
xsa report
```

Local development acceptance can use `XSA_TEST_SUBSCRIPTION_URL`; never commit
the variable value, live response, reports, logs, or credentials.

Sensitive raw export:

```bash
xsa raw export INPUT --mode all --include-sensitive --yes --output-dir /tmp/xsa-raw
xsa raw inspect-permissions /tmp/xsa-raw
```

Generated client configuration export:

```bash
xsa config build INPUT --per-server --include-sensitive --yes --output-dir /tmp/xsa-client-configs
```

Raw exports and generated configs may contain working access credentials. Keep
them outside the repository unless you are using sanitized fixtures.
