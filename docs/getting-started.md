# Getting Started

Start with:

```bash
xsa quick INPUT
```

`quick` is passive and redacted. It does not validate, export raw credentials,
or run active network checks.

Use `xsa guide` when you are unsure which command matches your input.

Next:

- one subscription URL: `xsa inspect URL`
- one proxy link per line: `xsa inspect-links FILE`
- one subscription URL per line:
  `xsa inspect --input-file FILE --input-file-mode subscription-urls`
- syntax validation: add `--validate`
- passive enrichment: add `--full`
- active checks: add `--check-reachability --authorized`

