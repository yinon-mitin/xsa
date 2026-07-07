# Troubleshooting

## Command Not Found

Meaning: the `xsa` console script is not on your PATH.

Try:

```bash
python -m pip install -e ".[dev]"
xsa doctor
```

## Python Version Unsupported

Use Python 3.12 or newer.

## Xray Binary Not Found

Meaning: Xray-compatible validation cannot run.

Try:

```bash
xsa validator list
xsa validator doctor
```

## Hysteria Binary Not Found

Meaning: Hysteria 2 parsing can work, but official validation cannot run.

Try:

```bash
xsa validator list
```

Install or configure the official Hysteria binary before expecting Hysteria
validation.

## Validator Missing Or Unsupported

Validation depends on local binaries and supported command modes. Missing
validators are not parse failures.

## Subscription Returned No Configurations

Likely causes: wrong input type, expired token, unsupported wrapper, or malformed
payload.

Try:

```bash
xsa inspect INPUT --debug-fields
```

## HTTP 401, 403, 404, 429, Or 5xx

The subscription server rejected, rate-limited, or failed the request. Check
authorization, token validity, request profile, and retry later if rate-limited.

## Wrong Input-File Mode

Use:

```bash
xsa inspect --input-file subscriptions.txt --input-file-mode subscription-urls
xsa inspect-links proxies.txt
```

## Malformed VLESS Line

The line is not a valid URI or has missing host, port, or UUID shape. The file
continues unless `--fail-fast` is used.

## GeoIP Database Unavailable

GeoIP is optional and local-database based. Configure database paths before
expecting city/country results.

## RDAP, ASN, DNS, Or Timeout Errors

Passive providers can fail independently. XSA should preserve structured
errors instead of aborting the whole report.

## Permission Denied Or Output Exists

Choose a writable output path or pass `--force` only for commands where
overwriting is safe and intended.

## Sensitive Export Refused

Raw/config exports require:

```bash
--include-sensitive --yes
```

## Active Checks Refused

Active checks require:

```bash
--authorized
```

## No Proxy Test URL Configured

Protocol-aware proxy checks are not complete in this beta. Reachability checks
do not prove proxy tunnel availability.

## Cache Locked Or Corrupted

Try:

```bash
xsa cache doctor
xsa cache clear --expired
xsa cache vacuum
```

