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
