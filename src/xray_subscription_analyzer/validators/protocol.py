"""Protocol-neutral validation registry."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Protocol

from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.models import (
    NormalizedConfiguration,
    ProtocolValidationResult,
    ValidationContext,
    ValidatorAvailability,
)
from xray_subscription_analyzer.validators.hysteria2 import Hysteria2Validator
from xray_subscription_analyzer.validators.xray_protocol import XrayCoreValidator


class ProtocolValidator(Protocol):
    """Validator interface for protocol-specific static validation."""

    protocol: str
    name: str

    async def detect(self) -> ValidatorAvailability:
        """Detect local validator availability."""

    async def validate(
        self,
        configuration: NormalizedConfiguration,
        context: ValidationContext,
    ) -> ProtocolValidationResult:
        """Validate one normalized configuration."""


XRAY_COMPATIBLE_PROTOCOLS = {"vless", "vmess", "trojan", "shadowsocks", "socks", "http"}


class ValidatorRegistry:
    """Protocol validator lookup with explicit family boundaries."""

    def __init__(
        self,
        *,
        config: AppConfig | None = None,
        hysteria2_binary_paths: list[Path] | None = None,
        artifacts: Any | None = None,
    ) -> None:
        self.config = config or AppConfig()
        self.artifacts = artifacts
        self._hysteria2 = Hysteria2Validator(
            config=self.config,
            binary_paths=hysteria2_binary_paths,
        )
        self._xray = XrayCoreValidator(config=self.config, artifacts=artifacts)

    def all_validators(self) -> list[ProtocolValidator]:
        """Return concrete validator instances."""

        return [self._xray, self._hysteria2]

    def get_for_protocol(self, protocol: str) -> ProtocolValidator | None:
        """Return the validator for one normalized protocol, if supported."""

        normalized = protocol.lower()
        if normalized in XRAY_COMPATIBLE_PROTOCOLS:
            return self._xray
        if normalized == "hysteria2":
            return self._hysteria2
        return None


async def validate_configurations(
    configurations: list[NormalizedConfiguration],
    *,
    registry: ValidatorRegistry,
    protocol: str | None = None,
    context: ValidationContext | None = None,
    artifacts: Any | None = None,
) -> list[ProtocolValidationResult]:
    """Validate configurations with compatible protocol validators only."""

    results: list[ProtocolValidationResult] = []
    effective_context = context or ValidationContext()
    for configuration in configurations:
        config_protocol = configuration.connection.protocol.lower()
        if protocol and protocol.lower() != config_protocol:
            continue
        validator = registry.get_for_protocol(config_protocol)
        if validator is None:
            results.append(
                ProtocolValidationResult(
                    protocol=config_protocol,
                    validator="none",
                    state="validator_unsupported",
                    valid=None,
                    generated_config_label="generated_validation_unavailable",
                    error="No compatible validator is registered for this protocol.",
                )
            )
            continue
        if artifacts is not None and isinstance(validator, XrayCoreValidator):
            validator.artifacts = artifacts
        results.append(await validator.validate(configuration, effective_context))
    return results
