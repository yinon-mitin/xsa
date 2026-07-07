# Generated CLI Help Reference

Generated from `xsa --help` and command help output.

## `xsa --help`

```text
Usage: xsa [OPTIONS] COMMAND [ARGS]...                                         
                                                                                
 Analyze authorized Xray subscription inputs into complete reports.             
                                                                                
╭─ Options ────────────────────────────────────────────────────────────────────╮
│ --version                     Show version and exit.                         │
│ --install-completion          Install completion for the current shell.      │
│ --show-completion             Show completion for the current shell, to copy │
│                               it or customize the installation.              │
│ --help                        Show this message and exit.                    │
╰──────────────────────────────────────────────────────────────────────────────╯
╭─ Commands ───────────────────────────────────────────────────────────────────╮
│ inspect        Create one isolated report from one input.                    │
│ inspect-links  Analyze a local file containing one proxy link per line.      │
│ validate       Validate configurations with compatible protocol validators.  │
│ quick          Safest beginner analysis: passive parsing, redacted Markdown, │
│                no active checks.                                             │
│ examples       Print safe placeholder examples grouped by task.              │
│ guide          Print a small command decision guide without executing        │
│                anything.                                                     │
│ init           Initialize a professional workspace directory.                │
│ doctor         Check local installation health.                              │
│ decrypt        Decode an encrypted link using a local backend.               │
│ fetch          Fetch registered workspace sources.                           │
│ parse          Parse fetched workspace observations.                         │
│ analyze        Analyze normalized workspace configurations.                  │
│ check          Run explicitly authorized workspace checks.                   │
│ enrich         Run optional workspace enrichment providers.                  │
│ report         Render workspace reports.                                     │
│ diff           Compare workspace observations.                               │
│ export         Export workspace data.                                        │
│ profile        Manage request profiles.                                      │
│ cache          Inspect and clear local caches.                               │
│ source         Manage workspace subscription sources.                        │
│ dns            Inspect DNS data.                                             │
│ ip             Inspect endpoint infrastructure.                              │
│ endpoint       Run authorized endpoint checks.                               │
│ raw            Export protected source artifacts.                            │
│ config         Build generated Xray client configs.                          │
│ hysteria2      Export and validate Hysteria 2 configs.                       │
│ validator      Inspect protocol validators.                                  │
╰──────────────────────────────────────────────────────────────────────────────╯
```

## `xsa quick --help`

```text
Usage: xsa quick [OPTIONS] [INPUT_VALUE]                                       
                                                                                
 Safest beginner analysis: passive parsing, redacted Markdown, no active        
 checks.                                                                        
                                                                                
╭─ Arguments ──────────────────────────────────────────────────────────────────╮
│   [input_value]      TEXT  Subscription URL, proxy-link file, local config,  │
│                            or payload.                                       │
╰──────────────────────────────────────────────────────────────────────────────╯
╭─ Options ────────────────────────────────────────────────────────────────────╮
│ --output        PATH  Markdown report output path. Defaults to /tmp.         │
│ --help                Show this message and exit.                            │
╰──────────────────────────────────────────────────────────────────────────────╯
```

## `xsa inspect --help`

```text
Usage: xsa inspect [OPTIONS] [INPUT_VALUES]...                                 
                                                                                
 Create one isolated report from one input.                                     
                                                                                
╭─ Arguments ──────────────────────────────────────────────────────────────────╮
│   [input_values]...      TEXT  Authorized URLs, file paths, payloads, or     │
│                                links.                                        │
╰──────────────────────────────────────────────────────────────────────────────╯
╭─ Options ────────────────────────────────────────────────────────────────────╮
│ --profile                                      TEXT     Request profile      │
│                                                         name.                │
│                                                         [default: generic]   │
│ --format                                       TEXT     Report format:       │
│                                                         markdown, json, or   │
│                                                         html.                │
│                                                         [default: markdown]  │
│ --output                                       PATH     Report output path.  │
│ --output-dir                                   PATH     Batch report output  │
│                                                         directory.           │
│                                                         [default:            │
│                                                         xsa-reports]         │
│ --input-file                                   PATH     Read one input per   │
│                                                         non-empty line from  │
│                                                         this file.           │
│ --input-file-mode                              TEXT     Input-file mode:     │
│                                                         auto,                │
│                                                         subscription-urls,   │
│                                                         proxy-links, or      │
│                                                         raw-payload.         │
│                                                         [default: auto]      │
│ --stdin                                                 Read one input per   │
│                                                         line from stdin.     │
│ --aggregate-report      --no-aggregate-rep…             Write an aggregate   │
│                                                         report for batch     │
│                                                         inputs.              │
│                                                         [default:            │
│                                                         no-aggregate-report] │
│ --max-concurrency                              INTEGER  Maximum concurrent   │
│                                                         batch inspections.   │
│                                                         [default: 4]         │
│ --full                  --no-full                       Generate a full      │
│                                                         intelligence report. │
│                                                         [default: no-full]   │
│ --offline               --no-offline                    Do not perform       │
│                                                         external network     │
│                                                         requests.            │
│                                                         [default:            │
│                                                         no-offline]          │
│ --authorized            --no-authorized                 Confirm              │
│                                                         authorization for    │
│                                                         active checks.       │
│                                                         [default:            │
│                                                         no-authorized]       │
│ --check                 --no-check                      Run active endpoint  │
│                                                         checks.              │
│                                                         [default: no-check]  │
│ --check-reachability                                    Run authorized       │
│                                                         DNS/TCP/TLS checks.  │
│ --check-latency                                         Collect repeated     │
│                                                         latency samples.     │
│ --latency-samples                              INTEGER  Latency/check sample │
│                                                         count.               │
│                                                         [default: 1]         │
│ --user-agent                                   TEXT     Override request     │
│                                                         User-Agent.          │
│ --include-sensitive     --no-include-sensi…             Include credentials  │
│                                                         in local report      │
│                                                         output only.         │
│                                                         [default:            │
│                                                         no-include-sensitiv… │
│ --verbose               --no-verbose                    Increase console     │
│                                                         logging verbosity.   │
│                                                         [default:            │
│                                                         no-verbose]          │
│ --debug-fields          --no-debug-fields               Emit                 │
│                                                         field-preservation   │
│                                                         diagnostics.         │
│                                                         [default:            │
│                                                         no-debug-fields]     │
│ --strict-preservati…    --no-strict-preser…             Fail if              │
│                                                         field-preservation   │
│                                                         diagnostics find     │
│                                                         dropped fields.      │
│                                                         [default:            │
│                                                         no-strict-preservat… │
│ --export-raw            --no-export-raw                 Export raw           │
│                                                         subscription         │
│                                                         response beside the  │
│                                                         report.              │
│                                                         [default:            │
│                                                         no-export-raw]       │
│ --export-original-o…    --no-export-origin…             Export original      │
│                                                         outbound JSON beside │
│                                                         the report.          │
│                                                         [default:            │
│                                                         no-export-original-… │
│ --export-reconstruc…    --no-export-recons…             Export reconstructed │
│                                                         outbound JSON beside │
│                                                         the report.          │
│                                                         [default:            │
│                                                         no-export-reconstru… │
│ --yes                                                   Acknowledge          │
│                                                         sensitive raw/config │
│                                                         export warnings.     │
│ --force                 --no-force                      Overwrite raw/config │
│                                                         export output files. │
│                                                         [default: no-force]  │
│ --enrich-dns                                            Collect optional DNS │
│                                                         enrichment.          │
│ --enrich-network                                        Collect optional     │
│                                                         RDAP/ASN/GeoIP       │
│                                                         enrichment.          │
│ --dns-resolver                                 TEXT     DNS resolver: system │
│                                                         or resolver IP.      │
│ --compare-dns-resol…    --no-compare-dns-r…             Compare system,      │
│                                                         1.1.1.1, 8.8.8.8,    │
│                                                         and 9.9.9.9.         │
│                                                         [default:            │
│                                                         no-compare-dns-reso… │
│ --no-cache                                              Disable enrichment   │
│                                                         cache.               │
│ --refresh-cache                                         Refresh enrichment   │
│                                                         cache entries.       │
│ --allow-stale-cache                                     Use stale cache      │
│                                                         entries when         │
│                                                         available.           │
│ --validate                                              Run compatible       │
│                                                         static protocol      │
│                                                         validators.          │
│ --help                                                  Show this message    │
│                                                         and exit.            │
╰──────────────────────────────────────────────────────────────────────────────╯
```

## `xsa inspect-links --help`

```text
Usage: xsa inspect-links [OPTIONS] FILE                                        
                                                                                
 Analyze a local file containing one proxy link per line.                       
                                                                                
╭─ Arguments ──────────────────────────────────────────────────────────────────╮
│ *    file      PATH  Line-delimited proxy-link file. [required]              │
╰──────────────────────────────────────────────────────────────────────────────╯
╭─ Options ────────────────────────────────────────────────────────────────────╮
│ --format                                       TEXT     Report format:       │
│                                                         markdown, json,      │
│                                                         jsonl, csv, or       │
│                                                         parquet.             │
│                                                         [default: markdown]  │
│ --output                                       PATH     Output path.         │
│ --output-dir                                   PATH     Output directory.    │
│                                                         [default:            │
│                                                         xsa-link-reports]    │
│ --one-report-per-li…                                    Reserved for         │
│                                                         per-link reports.    │
│ --aggregate-report                                      Write the aggregate  │
│                                                         report.              │
│                                                         [default: True]      │
│ --export-reconstruc…    --no-export-recons…             Reserved for         │
│                                                         sensitive            │
│                                                         reconstructed        │
│                                                         outbound export.     │
│                                                         [default:            │
│                                                         no-export-reconstru… │
│ --include-sensitive     --no-include-sensi…             Required for future  │
│                                                         sensitive per-link   │
│                                                         exports.             │
│                                                         [default:            │
│                                                         no-include-sensitiv… │
│ --validate-xray                                         Reserved for Xray    │
│                                                         validation.          │
│ --validate                                              Run compatible       │
│                                                         static protocol      │
│                                                         validators.          │
│ --debug-fields                                          Accepted for parity  │
│                                                         with inspect field   │
│                                                         diagnostics.         │
│ --strict-preservati…                                    Fail if malformed    │
│                                                         link records are     │
│                                                         found.               │
│ --enrich-dns                                            Reserved for DNS     │
│                                                         enrichment.          │
│ --enrich-network                                        Reserved for network │
│                                                         enrichment.          │
│ --check-reachability                                    Reserved for active  │
│                                                         reachability checks. │
│ --check-latency                                         Reserved for active  │
│                                                         latency checks.      │
│ --check-proxy                                           Reserved for         │
│                                                         protocol-aware proxy │
│                                                         checks.              │
│ --authorized                                            Confirm              │
│                                                         authorization for    │
│                                                         active checks.       │
│ --deduplicate           --no-deduplicate                Mark duplicate       │
│                                                         relationships.       │
│                                                         [default:            │
│                                                         deduplicate]         │
│ --keep-duplicates       --drop-duplicates               Retain duplicate     │
│                                                         observations.        │
│                                                         [default:            │
│                                                         keep-duplicates]     │
│ --chunk-size                                   INTEGER  Streaming chunk size │
│                                                         hint.                │
│ --max-concurrency                              INTEGER  Reserved concurrency │
│                                                         limit.               │
│                                                         [default: 4]         │
│ --continue-on-error     --no-continue-on-e…             Continue after bad   │
│                                                         lines.               │
│                                                         [default:            │
│                                                         continue-on-error]   │
│ --fail-fast                                             Abort on first       │
│                                                         malformed line.      │
│ --max-detailed-conf…                           INTEGER  Markdown detail      │
│                                                         limit.               │
│ --help                                                  Show this message    │
│                                                         and exit.            │
╰──────────────────────────────────────────────────────────────────────────────╯
```

## `xsa validate --help`

```text
Usage: xsa validate [OPTIONS] INPUT_VALUE                                      
                                                                                
 Validate configurations with compatible protocol validators.                   
                                                                                
╭─ Arguments ──────────────────────────────────────────────────────────────────╮
│ *    input_value      TEXT  Authorized input or generated config path.       │
│                             [required]                                       │
╰──────────────────────────────────────────────────────────────────────────────╯
╭─ Options ────────────────────────────────────────────────────────────────────╮
│ --protocol               TEXT  Restrict validation to one protocol.          │
│ --xray-binary            PATH  Xray binary path. Can be supplied multiple    │
│                                times.                                        │
│ --hysteria-binary        PATH  Official Hysteria binary path. Can be         │
│                                supplied repeatedly.                          │
│ --help                         Show this message and exit.                   │
╰──────────────────────────────────────────────────────────────────────────────╯
```

## `xsa raw export --help`

```text
Usage: xsa raw export [OPTIONS] [INPUT_VALUES]...                              
                                                                                
 Export sensitive raw source artifacts.                                         
                                                                                
╭─ Arguments ──────────────────────────────────────────────────────────────────╮
│   [input_values]...      TEXT  Authorized URLs, file paths, payloads, or     │
│                                links.                                        │
╰──────────────────────────────────────────────────────────────────────────────╯
╭─ Options ────────────────────────────────────────────────────────────────────╮
│ --mode                                   [response|source  Raw export mode.  │
│                                          -items|original-  [default: all]    │
│                                          outbounds|recons                    │
│                                          tructed-outbound                    │
│                                          s|all]                              │
│ --profile                                TEXT              Request profile   │
│                                                            name.             │
│                                                            [default:         │
│                                                            generic]          │
│ --output-dir                             PATH              Raw export output │
│                                                            directory.        │
│                                                            [default:         │
│                                                            xsa-raw-export]   │
│ --input-file                             PATH              Read one input    │
│                                                            per non-empty     │
│                                                            line from this    │
│                                                            file.             │
│ --stdin                                                    Read one input    │
│                                                            per line from     │
│                                                            stdin.            │
│ --include-sensit…    --no-include-se…                      Acknowledge that  │
│                                                            raw exports       │
│                                                            include           │
│                                                            credentials.      │
│                                                            [default:         │
│                                                            no-include-sensi… │
│ --yes                                                      Proceed           │
│                                                            noninteractively  │
│                                                            after warning.    │
│ --force              --no-force                            Overwrite         │
│                                                            existing export   │
│                                                            files.            │
│                                                            [default:         │
│                                                            no-force]         │
│ --user-agent                             TEXT              Override request  │
│                                                            User-Agent.       │
│ --stdout                                                   Write a single    │
│                                                            raw response to   │
│                                                            stdout.           │
│ --verbose            --no-verbose                          Increase console  │
│                                                            logging           │
│                                                            verbosity.        │
│                                                            [default:         │
│                                                            no-verbose]       │
│ --help                                                     Show this message │
│                                                            and exit.         │
╰──────────────────────────────────────────────────────────────────────────────╯
```

## `xsa config build --help`

```text
Usage: xsa config build [OPTIONS] INPUT_VALUE                                  
                                                                                
 Build generated Xray client configurations.                                    
                                                                                
╭─ Arguments ──────────────────────────────────────────────────────────────────╮
│ *    input_value      TEXT  Authorized URL, file, payload, or link.          │
│                             [required]                                       │
╰──────────────────────────────────────────────────────────────────────────────╯
╭─ Options ────────────────────────────────────────────────────────────────────╮
│ --profile                                       TEXT  Request profile name.  │
│                                                       [default: generic]     │
│ --per-server                                          Write one config per   │
│                                                       server.                │
│ --combined                                            Write one combined     │
│                                                       config.                │
│ --output-dir                                    PATH  Output directory.      │
│ --output                                        PATH  Combined config output │
│                                                       path.                  │
│ --include-sensitive    --no-include-sensiti…          Acknowledge generated  │
│                                                       configs include        │
│                                                       credentials.           │
│                                                       [default:              │
│                                                       no-include-sensitive]  │
│ --yes                                                 Proceed                │
│                                                       noninteractively after │
│                                                       warning.               │
│ --force                --no-force                     Overwrite existing     │
│                                                       generated configs.     │
│                                                       [default: no-force]    │
│ --user-agent                                    TEXT  Override request       │
│                                                       User-Agent.            │
│ --validate                                            Validate generated     │
│                                                       configs with           │
│                                                       Xray-core.             │
│ --xray-binary                                   PATH  Xray binary path. Can  │
│                                                       be supplied multiple   │
│                                                       times.                 │
│ --help                                                Show this message and  │
│                                                       exit.                  │
╰──────────────────────────────────────────────────────────────────────────────╯
```

## `xsa validator --help`

```text
Usage: xsa validator [OPTIONS] COMMAND [ARGS]...                               
                                                                                
 Inspect protocol validators.                                                   
                                                                                
╭─ Options ────────────────────────────────────────────────────────────────────╮
│ --help          Show this message and exit.                                  │
╰──────────────────────────────────────────────────────────────────────────────╯
╭─ Commands ───────────────────────────────────────────────────────────────────╮
│ list    List protocol validators and local availability.                     │
│ doctor  Print protocol validator diagnostics as JSON.                        │
╰──────────────────────────────────────────────────────────────────────────────╯
```

## `xsa cache --help`

```text
Usage: xsa cache [OPTIONS] COMMAND [ARGS]...                                   
                                                                                
 Inspect and clear local caches.                                                
                                                                                
╭─ Options ────────────────────────────────────────────────────────────────────╮
│ --help          Show this message and exit.                                  │
╰──────────────────────────────────────────────────────────────────────────────╯
╭─ Commands ───────────────────────────────────────────────────────────────────╮
│ status  Show cache status.                                                   │
│ clear   Clear local caches.                                                  │
│ vacuum  Compact the local cache database.                                    │
│ doctor  Check cache database integrity and schema compatibility.             │
╰──────────────────────────────────────────────────────────────────────────────╯
```

## `xsa doctor --help`

```text
Usage: xsa doctor [OPTIONS]                                                    
                                                                                
 Check local installation health.                                               
                                                                                
╭─ Options ────────────────────────────────────────────────────────────────────╮
│ --help          Show this message and exit.                                  │
╰──────────────────────────────────────────────────────────────────────────────╯
```
