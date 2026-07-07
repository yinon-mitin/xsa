# Input Types

`xsa` behaves differently depending on what you give it.

| Input | Meaning | Command |
|---|---|---|
| One subscription URL | A URL that returns a subscription payload | `xsa inspect URL` |
| Subscription URL list | A text file with one subscription URL per line | `xsa inspect --input-file FILE --input-file-mode subscription-urls` |
| Proxy-link file | A text file with one `vless://`, `trojan://`, `vmess://`, `ss://`, or `hysteria2://` link per line | `xsa inspect-links FILE` |
| Raw payload file | A local file containing JSON, Base64, or mixed subscription text | `xsa inspect FILE` |
| Xray JSON | Local or fetched JSON containing Xray outbounds | `xsa inspect FILE` |
| Hysteria 2 YAML/JSON | Local Hysteria client configuration | `xsa inspect FILE` |

## Subscription URL

A subscription URL is fetched over HTTP(S). Treat it as a secret because the
path or query string often contains access tokens.

## Subscription URL List

Use this for batch subscription analysis:

```bash
xsa inspect --input-file subscriptions.txt --input-file-mode subscription-urls
```

Blank lines and comments are ignored. Each URL is processed as a separate
source.

## Proxy-Link File

Use this for a local text file where each line is already a proxy
configuration:

```bash
xsa inspect-links proxies.txt
```

Do not use `inspect-links` for a file of subscription URLs.

## Raw Payload

Use `xsa inspect FILE` for local JSON, Base64, mixed links, Xray JSON, or
Hysteria 2 YAML/JSON.

## Ambiguous Files

If a file contains `https://` lines, choose explicitly:

- subscription URLs: `--input-file-mode subscription-urls`
- HTTP proxy links inside a proxy-link file: `xsa inspect-links FILE`

