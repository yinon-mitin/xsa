# Recipe: Run Authorized Reachability Checks

Goal: collect point-in-time endpoint reachability observations.

```bash
xsa inspect "https://example.com/subscription-token" \
  --check-reachability \
  --authorized
```

Only use this for endpoints you are authorized to test. TCP reachability is not
proof of proxy tunnel availability.

