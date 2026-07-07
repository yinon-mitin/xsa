# Recipe: Analyze One Subscription URL

Goal: create a redacted Markdown report from one authorized subscription URL.

```bash
xsa inspect "https://example.com/subscription-token" --output /tmp/xsa-report.md
```

What happens: XSA fetches the URL, parses configurations, and writes a report.

Common mistake: using a real token in screenshots or issue comments.

Next step: add `--validate` if you have Xray-core or the relevant validator.

