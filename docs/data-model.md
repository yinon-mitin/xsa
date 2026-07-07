# Data Model

The canonical model stores typed normalized values beside sanitized
source-faithful structures. Major objects include:

- `SourceInput`
- `RequestProfile`
- `FetchResult`
- `DetectionResult`
- `ParsedConfiguration`
- `NormalizedConfiguration`
- `ConnectionSettings`
- `StreamSettings`
- `MuxSettings`
- `Hysteria2Settings`
- `Endpoint`
- `EvidenceRecord`
- `UnknownField`
- `AnalysisFinding`

Hysteria 2 is a protocol-specific branch on `NormalizedConfiguration`, separate
from Xray stream settings. It includes Hysteria TLS, obfuscation, UDP transport
and port hopping, QUIC, congestion, bandwidth, resolver, and local listener
mode data.

Later phases extend this with deeper validation, protocol-aware reachability,
WHOIS fallback, workspace history, and correlation graph models.

Absence is represented separately from explicit `null`, `false`, `0`, `""`,
`{}`, and `[]`.
