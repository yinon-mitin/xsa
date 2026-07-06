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
- `Endpoint`
- `EvidenceRecord`
- `UnknownField`
- `AnalysisFinding`

Later phases extend this with DNS policy, routing policy, balancers, validation,
reachability, latency, registry, ASN, GeoIP, and correlation graph models.

Absence is represented separately from explicit `null`, `false`, `0`, `""`,
`{}`, and `[]`.
