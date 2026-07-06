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


class AppConfig(BaseModel):
    """Top-level runtime configuration."""

    workspace: Path = Path(".xsa-workspace")
    limits: Limits = Field(default_factory=Limits)
    allow_private_sources: bool = False
    telemetry_enabled: bool = False
