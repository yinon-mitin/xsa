"""Application configuration primitives."""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, Field


class Limits(BaseModel):
    """Default safety limits for bounded processing."""

    max_response_bytes: int = Field(default=5_000_000, ge=1)
    max_decoded_bytes: int = Field(default=20_000_000, ge=1)
    max_decode_depth: int = Field(default=5, ge=0, le=20)
    request_timeout_seconds: float = Field(default=15.0, gt=0)
    redirect_limit: int = Field(default=5, ge=0, le=20)


class RawExportConfig(BaseModel):
    """Secure defaults for credential-bearing raw exports."""

    enabled: bool = False
    default_output_dir: Path | None = None
    require_confirmation: bool = True
    file_mode: str = "0600"
    directory_mode: str = "0700"
    warn_inside_git_repository: bool = True
    allow_stdout: bool = False
    allow_workspace_persistence: bool = False


class CacheConfig(BaseModel):
    """Persistent cache defaults for passive enrichment providers."""

    path: Path = Path(".xsa-cache/index.sqlite3")
    dns_negative_ttl_seconds: int = Field(default=300, ge=0)
    rdap_ttl_seconds: int = Field(default=86_400, ge=0)
    asn_ttl_seconds: int = Field(default=86_400, ge=0)
    geoip_ttl_seconds: int = Field(default=604_800, ge=0)


class GeoIpConfig(BaseModel):
    """Local GeoIP database configuration."""

    enabled: bool = False
    city_database: Path | None = None
    asn_database: Path | None = None


class LinkFileConfig(BaseModel):
    """Limits for line-delimited proxy-link files."""

    maximum_file_size_bytes: int = Field(default=104_857_600, ge=1)
    maximum_line_length_bytes: int = Field(default=65_536, ge=1)
    maximum_links: int = Field(default=1_000_000, ge=1)
    default_chunk_size: int = Field(default=1_000, ge=1)
    max_detailed_configurations: int = Field(default=1_000, ge=0)


class ValidatorBinaryConfig(BaseModel):
    """Configured protocol validator binary."""

    path: Path
    label: str = "configured"


class Hysteria2ValidatorConfig(BaseModel):
    """Official Hysteria validator configuration."""

    binaries: list[ValidatorBinaryConfig] = Field(default_factory=list)
    timeout_seconds: float = Field(default=10.0, gt=0)


class ValidatorsConfig(BaseModel):
    """Protocol validator configuration."""

    hysteria2: Hysteria2ValidatorConfig = Field(default_factory=Hysteria2ValidatorConfig)


class AppConfig(BaseModel):
    """Top-level runtime configuration."""

    workspace: Path = Path(".xsa-workspace")
    limits: Limits = Field(default_factory=Limits)
    raw_exports: RawExportConfig = Field(default_factory=RawExportConfig)
    cache: CacheConfig = Field(default_factory=CacheConfig)
    geoip: GeoIpConfig = Field(default_factory=GeoIpConfig)
    link_files: LinkFileConfig = Field(default_factory=LinkFileConfig)
    validators: ValidatorsConfig = Field(default_factory=ValidatorsConfig)
    allow_private_sources: bool = False
    telemetry_enabled: bool = False
