# Recipe: Analyze A File With Subscription URLs

Goal: analyze many subscription URLs from one file.

```bash
xsa inspect \
  --input-file subscriptions.txt \
  --input-file-mode subscription-urls \
  --aggregate-report \
  --output-dir /tmp/xsa-subscriptions
```

This fetches each URL independently. Do not use `inspect-links` for this file
type.

