# Security Policy

Report vulnerabilities privately to the repository maintainers once the project
is published. Do not include live subscription secrets in public reports.

The project has these security defaults:

- no telemetry;
- no hidden external requests;
- active checks disabled unless explicitly authorized;
- SSRF protections for subscription fetching;
- no shell execution of subscription content;
- log redaction that cannot be disabled by `--include-sensitive`;
- local-only encrypted-link handling.
