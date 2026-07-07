"""Canonical data, evidence, and provenance models."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr


class EvidenceType(StrEnum):
    """Evidence classes used by every important result."""

    OBSERVED = "observed"
    DERIVED = "derived"
    MEASURED = "measured"
    REGISTRY = "registry"
    GEOLOCATION = "geolocation"
    HEURISTIC = "heuristic"
    UNAVAILABLE = "unavailable"


class FieldState(StrEnum):
    """Distinguishes absence from explicit values."""

    ABSENT = "absent"
    NULL = "null"
    VALUE = "value"


class Provenance(BaseModel):
    """Where a value came from and how it was handled."""

    model_config = ConfigDict(extra="forbid")

    source: str
    source_pointer: str | None = None
    parser: str | None = None
    provider: str | None = None
    transformation: str | None = None
    retrieved_at: datetime | None = None
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    warnings: list[str] = Field(default_factory=list)
    error: str | None = None


class EvidenceRecord(BaseModel):
    """A typed value plus evidence and provenance metadata."""

    model_config = ConfigDict(extra="allow")

    value: Any = None
    evidence_type: EvidenceType
    provenance: Provenance
    state: FieldState = FieldState.VALUE


class UnknownField(BaseModel):
    """Source-faithful field that the current schema does not understand."""

    key: str
    value: Any
    source_path: str
    parent_path: str | None = None
    parser_context: str | None = None


class PreservationStatus(StrEnum):
    """Field-preservation diagnostic statuses."""

    PRESERVED = "preserved"
    TRANSFORMED = "transformed"
    REDACTED = "redacted"
    UNSUPPORTED = "unsupported"
    DROPPED = "dropped"


class SourceArtifactKind(StrEnum):
    """Protected source-artifact categories used before report redaction."""

    RAW_RESPONSE = "raw_response"
    SOURCE_ITEM = "source_item"
    ORIGINAL_OUTBOUND = "original_outbound"
    RECONSTRUCTED_OUTBOUND = "reconstructed_outbound"
    ORIGINAL_CLIENT_CONFIG = "original_client_config"
    GENERATED_CLIENT_CONFIG = "generated_client_config"


class ExportFidelity(StrEnum):
    """How faithfully an exported artifact represents the source."""

    BYTE_EXACT_ORIGINAL = "byte_exact_original"
    SEMANTIC_ORIGINAL = "semantic_original"
    SOURCE_ITEM_ORIGINAL = "source_item_original"
    RECONSTRUCTED = "reconstructed"
    GENERATED = "generated"
    UNAVAILABLE = "unavailable"


class FieldPreservationRecord(BaseModel):
    """End-to-end field-preservation mapping."""

    source_pointer: str
    source_json_pointer: str | None = None
    source_value_type: str | None = None
    source_value_present: bool = True
    parser_field: str | None = None
    parser_target: str | None = None
    normalized_field: str | None = None
    normalized_target: str | None = None
    report_field: str | None = None
    report_target: str | None = None
    status: PreservationStatus
    transformation: str | None = None
    redaction_reason: str | None = None
    unsupported_reason: str | None = None
    note: str | None = None


class FieldCoverageSummary(BaseModel):
    """Coverage summary for field-preservation diagnostics."""

    total_source_fields: int = 0
    preserved: int = 0
    transformed: int = 0
    redacted: int = 0
    unsupported: int = 0
    dropped: int = 0
    coverage_percentage: float = 100.0


class SourceInput(BaseModel):
    """A user-supplied source without leaking sensitive source identity."""

    kind: Literal["url", "file", "stdin", "raw", "encrypted_link"]
    display: str
    profile: str = "generic"
    retrieved_at: datetime | None = None


class RequestProfile(BaseModel):
    """Versioned, data-driven request profile metadata."""

    name: str
    application: str
    platform: str | None = None
    application_version: str | None = None
    profile_revision: str
    user_agent: str | None = None
    accept: str | None = None
    accept_encoding: str | None = None
    accept_language: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    http_version_preference: Literal["http1", "http2", "any"] = "any"
    verification_method: str = "documented-default"
    verification_date: str | None = None
    evidence_note: str
    stale: bool = False
    deprecated: bool = False
    unknown_behavior: list[str] = Field(default_factory=list)


class FetchResult(BaseModel):
    """Bounded HTTP fetch metadata and payload reference."""

    source: SourceInput
    status_code: int | None = None
    duration_ms: float | None = None
    response_size: int | None = None
    content_type: str | None = None
    content_encoding: str | None = None
    etag: str | None = None
    last_modified: str | None = None
    payload_sha256: str | None = None
    sanitized_redirect_chain: list[str] = Field(default_factory=list)


class DetectionResult(BaseModel):
    """Layered format detection result."""

    detected_type: str
    confidence: float = Field(ge=0.0, le=1.0)
    diagnostics: list[str] = Field(default_factory=list)


class DecodingStage(BaseModel):
    """A bounded decoding step applied to the source payload."""

    name: str
    input_size: int
    output_size: int
    diagnostics: list[str] = Field(default_factory=list)


class MuxSettings(BaseModel):
    """First-class MUX settings with explicit empty/false preservation."""

    present: bool
    enabled: EvidenceRecord | None = None
    concurrency: EvidenceRecord | None = None
    xudp_concurrency: EvidenceRecord | None = None
    xudp_proxy_udp443: EvidenceRecord | None = None
    source_faithful: dict[str, Any] = Field(default_factory=dict)
    unknown_fields: list[UnknownField] = Field(default_factory=list)


class StreamSettings(BaseModel):
    """Transport stream settings with known and unknown sections preserved."""

    network: EvidenceRecord | None = None
    security: EvidenceRecord | None = None
    reality_settings: dict[str, Any] | None = None
    tls_settings: dict[str, Any] | None = None
    sockopt: dict[str, Any] | None = None
    tcp_settings: dict[str, Any] | None = None
    grpc_settings: dict[str, Any] | None = None
    xhttp_settings: dict[str, Any] | None = None
    ws_settings: dict[str, Any] | None = None
    network_specific: dict[str, Any] | None = None
    source_faithful: dict[str, Any] = Field(default_factory=dict)
    unknown_fields: list[UnknownField] = Field(default_factory=list)


class PortRange(BaseModel):
    """A compact port range without expanding large Hysteria multi-port sets."""

    start: int
    end: int


class Hysteria2PortSet(BaseModel):
    """Source-faithful Hysteria 2 port or multi-port expression."""

    original: str
    ranges: list[PortRange] = Field(default_factory=list)
    unique_port_count: int | None = None


class Hysteria2TlsSettings(BaseModel):
    """Hysteria 2 TLS settings, separate from Xray TLS and REALITY."""

    sni: str | None = None
    insecure: bool | None = None
    pin_sha256: SecretStr | None = None
    pin_sha256_present: bool | None = None
    ca_present: bool | None = None
    client_certificate_present: bool | None = None
    client_key: SecretStr | None = None
    client_key_present: bool | None = None
    source_faithful: dict[str, Any] = Field(default_factory=dict)
    unknown_fields: dict[str, Any] = Field(default_factory=dict)


class Hysteria2ObfuscationSettings(BaseModel):
    """Hysteria 2 QUIC obfuscation settings."""

    type: str | None = None
    password: SecretStr | None = None
    password_present: bool | None = None
    min_packet_size: int | None = None
    max_packet_size: int | None = None
    source_faithful: dict[str, Any] = Field(default_factory=dict)
    unknown_fields: dict[str, Any] = Field(default_factory=dict)


class Hysteria2TransportSettings(BaseModel):
    """Hysteria 2 UDP transport and port-hopping settings."""

    type: str | None = None
    hop_interval: str | None = None
    min_hop_interval: str | None = None
    max_hop_interval: str | None = None
    source_faithful: dict[str, Any] = Field(default_factory=dict)
    unknown_fields: dict[str, Any] = Field(default_factory=dict)


class Hysteria2QuicSettings(BaseModel):
    """Hysteria 2 QUIC tuning settings."""

    init_stream_receive_window: int | None = None
    max_stream_receive_window: int | None = None
    init_conn_receive_window: int | None = None
    max_conn_receive_window: int | None = None
    max_idle_timeout: str | None = None
    keep_alive_period: str | None = None
    disable_path_mtu_discovery: bool | None = None
    sockopts: dict[str, Any] | None = None
    source_faithful: dict[str, Any] = Field(default_factory=dict)
    unknown_fields: dict[str, Any] = Field(default_factory=dict)


class Hysteria2CongestionSettings(BaseModel):
    """Hysteria 2 congestion-control settings."""

    type: str | None = None
    bbr_profile: str | None = None
    source_faithful: dict[str, Any] = Field(default_factory=dict)
    unknown_fields: dict[str, Any] = Field(default_factory=dict)


class Hysteria2BandwidthValue(BaseModel):
    """A Hysteria 2 bandwidth value with original and normalized forms."""

    original: str
    bits_per_second: int | None = None


class Hysteria2BandwidthSettings(BaseModel):
    """Hysteria 2 bandwidth declarations, not measured throughput."""

    up: Hysteria2BandwidthValue | None = None
    down: Hysteria2BandwidthValue | None = None
    source_faithful: dict[str, Any] = Field(default_factory=dict)
    unknown_fields: dict[str, Any] = Field(default_factory=dict)


class Hysteria2Settings(BaseModel):
    """Protocol-specific Hysteria 2 configuration data."""

    server: str
    host: str | None = None
    port: int | None = None
    port_omitted: bool = False
    multi_port: str | None = None
    port_set: Hysteria2PortSet | None = None
    auth: SecretStr | None = None
    auth_type: str | None = None
    tls: Hysteria2TlsSettings | None = None
    obfuscation: Hysteria2ObfuscationSettings | None = None
    transport: Hysteria2TransportSettings | None = None
    quic: Hysteria2QuicSettings | None = None
    congestion: Hysteria2CongestionSettings | None = None
    bandwidth: Hysteria2BandwidthSettings | None = None
    fast_open: bool | None = None
    lazy: bool | None = None
    resolver: dict[str, Any] | None = None
    local_modes: dict[str, Any] = Field(default_factory=dict)
    realm: dict[str, Any] | None = None
    source_faithful: dict[str, Any] = Field(default_factory=dict)
    unknown_fields: dict[str, Any] = Field(default_factory=dict)


class ConnectionSettings(BaseModel):
    """Common endpoint-facing connection settings."""

    protocol: str
    address: str | None = None
    port: int | None = None
    uuid_present: bool | None = None
    password_present: bool | None = None
    encryption: str | None = None
    flow: str | None = None
    outbound_tag: str | None = None
    source_display_name: str | None = None


class Endpoint(BaseModel):
    """Endpoint explicitly extracted from user-provided input."""

    host: str
    port: int
    protocol: str
    evidence: EvidenceRecord


class DnsPolicy(BaseModel):
    """Source-faithful client DNS policy."""

    source_faithful: dict[str, Any] = Field(default_factory=dict)
    servers: list[Any] = Field(default_factory=list)
    hosts: dict[str, Any] = Field(default_factory=dict)
    unknown_fields: list[UnknownField] = Field(default_factory=list)


class DnsRecordSet(BaseModel):
    """One structured DNS query result."""

    hostname: str
    record_type: str
    resolver: str
    answers: list[str] = Field(default_factory=list)
    ttl: int | None = None
    response_code: str | None = None
    status: Literal["success", "no_answer", "error"] = "success"
    query_duration_ms: float | None = None
    error: str | None = None


class DnsEnrichment(BaseModel):
    """DNS enrichment records for one hostname."""

    hostname: str
    records: list[DnsRecordSet] = Field(default_factory=list)
    cname_chain: list[str] = Field(default_factory=list)


class RegistryResult(BaseModel):
    """RDAP/registry result with personal contact details excluded."""

    query: str
    provider: str
    evidence_type: EvidenceType = EvidenceType.REGISTRY
    retrieved_at: datetime
    ip: str | None = None
    domain: str | None = None
    network_start: str | None = None
    network_end: str | None = None
    cidr: str | None = None
    network_handle: str | None = None
    network_name: str | None = None
    network_type: str | None = None
    status: list[str] = Field(default_factory=list)
    rir: str | None = None
    registration_country: str | None = None
    organization: str | None = None
    parent_network: str | None = None
    registration_date: str | None = None
    last_changed_date: str | None = None
    remarks: list[str] = Field(default_factory=list)
    abuse_contact_organization: str | None = None
    source_url_identifier: str | None = None
    raw_response_sha256: str | None = None
    error: str | None = None


class AsnResult(BaseModel):
    """ASN, BGP, ISP, and network-operator enrichment result."""

    ip: str
    asn: int | None = None
    as_name: str | None = None
    organization: str | None = None
    announced_prefix: str | None = None
    rir: str | None = None
    registration_country: str | None = None
    reverse_dns: str | None = None
    isp: str | None = None
    hosting_provider: str | None = None
    network_operator: str | None = None
    possible_hosting: bool | None = None
    possible_mobile: bool | None = None
    possible_residential: bool | None = None
    possible_anycast: bool | None = None
    provider: str
    retrieved_at: datetime
    confidence: Literal["high", "medium", "low"] = "low"
    evidence: list[str] = Field(default_factory=list)
    error: str | None = None


class GeoIpResult(BaseModel):
    """Approximate IP geolocation result."""

    ip: str
    country: str | None = None
    country_code: str | None = None
    registered_country: str | None = None
    registered_country_code: str | None = None
    region: str | None = None
    city: str | None = None
    postal_code: str | None = None
    timezone: str | None = None
    latitude: float | None = None
    longitude: float | None = None
    accuracy_radius_km: float | None = None
    asn: int | None = None
    as_name: str | None = None
    provider: str
    database_version: str | None = None
    retrieved_at: datetime
    confidence: Literal["high", "medium", "low"] = "low"
    evidence_type: EvidenceType = EvidenceType.GEOLOCATION
    error: str | None = None


class ProviderConflict(BaseModel):
    """A preserved disagreement between passive enrichment providers."""

    field: str
    values: dict[str, Any] = Field(default_factory=dict)
    evidence_type: EvidenceType = EvidenceType.HEURISTIC
    description: str


class EndpointInfrastructure(BaseModel):
    """Passive infrastructure enrichment for one endpoint IP."""

    endpoint: str
    ip: str
    address_resolution: list[DnsRecordSet] = Field(default_factory=list)
    reverse_dns: list[DnsRecordSet] = Field(default_factory=list)
    registry: list[RegistryResult] = Field(default_factory=list)
    asn: list[AsnResult] = Field(default_factory=list)
    geoip: list[GeoIpResult] = Field(default_factory=list)
    provider_conflicts: list[ProviderConflict] = Field(default_factory=list)


class LatencyStats(BaseModel):
    """Repeated measurement statistics for one latency metric."""

    metric: str
    sample_count: int
    minimum_ms: float | None = None
    average_ms: float | None = None
    maximum_ms: float | None = None
    median_ms: float | None = None
    p95_ms: float | None = None
    jitter_ms: float | None = None
    failure_ratio: float = 0.0
    timestamp: datetime


class ReachabilityResult(BaseModel):
    """Authorized point-in-time endpoint reachability result."""

    host: str
    port: int
    state: Literal[
        "not_tested",
        "dns_failed",
        "tcp_unreachable",
        "tcp_reachable",
        "tls_failed",
        "tls_reachable",
        "timeout",
        "rate_limited",
        "indeterminate",
    ]
    dns_addresses: list[str] = Field(default_factory=list)
    tcp_connect_latency_ms: float | None = None
    tls_handshake_latency_ms: float | None = None
    latency: list[LatencyStats] = Field(default_factory=list)
    error_class: str | None = None
    checked_at: datetime


class ValidatorAvailability(BaseModel):
    """Detected protocol validator availability."""

    protocol: str
    name: str
    available: bool
    binary: str | None = None
    label: str | None = None
    version: str | None = None
    status: Literal["available", "validator_missing", "validator_unsupported", "error"]
    error: str | None = None


class ValidationContext(BaseModel):
    """Protocol validation execution context."""

    timeout_seconds: float = 10.0


class GenerationContext(BaseModel):
    """Sensitive protocol config generation context."""

    purpose: Literal["validation", "runtime"] = "validation"
    local_socks_port: int | None = None


class GeneratedProtocolConfig(BaseModel):
    """Generated protocol-specific config held as sensitive content."""

    protocol: str
    format: Literal["json", "yaml"]
    purpose: Literal["validation", "runtime"]
    content: SecretStr
    source_fidelity: Literal["original", "semantic_original", "reconstructed", "generated"]
    generated_defaults: dict[str, Any] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)


class ProtocolValidationResult(BaseModel):
    """Protocol-neutral static validation result."""

    protocol: str
    validator: str
    state: Literal[
        "not_requested",
        "validator_missing",
        "validator_unsupported",
        "version_unsupported",
        "generated_config_failed",
        "valid",
        "invalid",
        "timeout",
        "execution_failed",
        "cleanup_failed",
        "indeterminate",
    ]
    valid: bool | None = None
    binary: str | None = None
    binary_label: str | None = None
    version: str | None = None
    duration_ms: float | None = None
    diagnostic_category: str | None = None
    stdout: str = ""
    stderr: str = ""
    checked_at: datetime | None = None
    generated_config_label: Literal[
        "generated_unvalidated",
        "generated_validated",
        "generated_validation_unavailable",
    ] = "generated_unvalidated"
    error: str | None = None


class RoutingRule(BaseModel):
    """Source-faithful routing rule with stable order."""

    index: int
    source_faithful: dict[str, Any] = Field(default_factory=dict)
    outbound_tag: str | None = None
    balancer_tag: str | None = None
    action: str = "unknown"
    unknown_fields: list[UnknownField] = Field(default_factory=list)


class Balancer(BaseModel):
    """Configured routing balancer."""

    tag: str | None = None
    selector: list[str] = Field(default_factory=list)
    strategy: dict[str, Any] | str | None = None
    fallback_tag: str | None = None
    source_faithful: dict[str, Any] = Field(default_factory=dict)
    unknown_fields: list[UnknownField] = Field(default_factory=list)


class RoutingPolicy(BaseModel):
    """Source-faithful client routing policy."""

    source_faithful: dict[str, Any] = Field(default_factory=dict)
    domain_strategy: str | None = None
    domain_matcher: str | None = None
    rules: list[RoutingRule] = Field(default_factory=list)
    balancers: list[Balancer] = Field(default_factory=list)
    unknown_fields: list[UnknownField] = Field(default_factory=list)


class ParsedConfiguration(BaseModel):
    """Parser output before semantic normalization."""

    parser_name: str
    source_pointer: str | None = None
    source_faithful: dict[str, Any] = Field(default_factory=dict)
    connection: ConnectionSettings | None = None
    stream_settings: StreamSettings | None = None
    mux: MuxSettings | None = None
    hysteria2: Hysteria2Settings | None = None
    unknown_fields: list[UnknownField] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    action: Literal["proxy", "direct", "block", "dns", "internal", "unsupported"] = "proxy"


class NormalizedConfiguration(BaseModel):
    """Canonical configuration used by analysis, storage, and reporting."""

    display_name: str | None = None
    connection: ConnectionSettings
    source_faithful: dict[str, Any] = Field(default_factory=dict)
    stream_settings: StreamSettings | None = None
    mux: MuxSettings | None = None
    hysteria2: Hysteria2Settings | None = None
    endpoints: list[Endpoint] = Field(default_factory=list)
    unknown_fields: list[UnknownField] = Field(default_factory=list)
    action: Literal["proxy", "direct", "block", "dns", "internal", "unsupported"] = "proxy"


class AnalysisFinding(BaseModel):
    """Static-analysis, validation, enrichment, or measurement finding."""

    title: str
    severity: Literal["info", "low", "medium", "high"]
    evidence_type: EvidenceType
    description: str
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    source_pointer: str | None = None
    rule_indices: list[int] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list)
    recommendation: str | None = None


class InspectReport(BaseModel):
    """Result of one `xsa inspect` pipeline run."""

    source: SourceInput
    fetch: FetchResult | None = None
    detection: DetectionResult
    decoding_stages: list[DecodingStage] = Field(default_factory=list)
    configurations: list[NormalizedConfiguration] = Field(default_factory=list)
    actions: list[ParsedConfiguration] = Field(default_factory=list)
    dns_policy: DnsPolicy | None = None
    routing_policy: RoutingPolicy | None = None
    balancers: list[Balancer] = Field(default_factory=list)
    dns_enrichment: list[DnsEnrichment] = Field(default_factory=list)
    endpoint_infrastructure: list[EndpointInfrastructure] = Field(default_factory=list)
    reachability: list[ReachabilityResult] = Field(default_factory=list)
    validation: list[ProtocolValidationResult] = Field(default_factory=list)
    findings: list[AnalysisFinding] = Field(default_factory=list)
    unknown_fields: list[UnknownField] = Field(default_factory=list)
    field_diagnostics: list[FieldPreservationRecord] = Field(default_factory=list)
    field_coverage_summary: FieldCoverageSummary = Field(default_factory=FieldCoverageSummary)


class LinkFileItem(BaseModel):
    """One source line from a line-delimited proxy-link file."""

    source_file: str
    line_number: int
    source_scheme: str | None = None
    raw_line: SecretStr
    raw_line_hash: str
    parse_status: Literal["parsed", "unsupported", "malformed", "ignored", "duplicate"]
    parse_error: str | None = None
    normalized_configuration_id: str | None = None
    duplicate_group: str | None = None
    validation: list[dict[str, Any]] = Field(default_factory=list)
    configuration: NormalizedConfiguration | None = None


class DuplicateGroup(BaseModel):
    """Duplicate relationship for source-line observations."""

    kind: str
    member_line_numbers: list[int]
    canonical_member: int
    evidence: list[str] = Field(default_factory=list)


class LinkFileAnalysisResult(BaseModel):
    """Aggregate result for one line-delimited proxy-link file."""

    source_file: str
    file_size: int
    lines_read: int = 0
    empty_lines: int = 0
    comment_lines: int = 0
    parsed_links: int = 0
    malformed_links: int = 0
    unsupported_links: int = 0
    duplicate_links: int = 0
    unique_configurations: int = 0
    unique_endpoints: int = 0
    items: list[LinkFileItem] = Field(default_factory=list)
    duplicate_groups: list[DuplicateGroup] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
