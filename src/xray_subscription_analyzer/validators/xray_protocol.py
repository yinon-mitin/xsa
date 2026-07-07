"""Protocol-neutral wrapper for Xray-core validation."""

from __future__ import annotations

from datetime import UTC, datetime

from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.models import (
    NormalizedConfiguration,
    ProtocolValidationResult,
    ValidationContext,
    ValidatorAvailability,
)
from xray_subscription_analyzer.validators import xray


class XrayCoreValidator:
    """Protocol validator wrapper for Xray-compatible protocols."""

    protocol = "xray-compatible"
    name = "xray-core"

    def __init__(self, *, config: AppConfig) -> None:
        self.config = config

    async def detect(self) -> ValidatorAvailability:
        """Detect Xray-core availability."""

        binaries = xray.configured_binaries()
        if not binaries:
            return ValidatorAvailability(
                protocol=self.protocol,
                name=self.name,
                available=False,
                status="validator_missing",
                error="No executable Xray binary was found.",
            )
        binary = binaries[0]
        version = xray.detect_version(binary)
        return ValidatorAvailability(
            protocol=self.protocol,
            name=self.name,
            available=True,
            binary=str(binary.path),
            label=binary.label,
            version=version,
            status="available",
        )

    async def validate(
        self,
        configuration: NormalizedConfiguration,
        context: ValidationContext,
    ) -> ProtocolValidationResult:
        """Return unavailable until per-configuration Xray generation is centralized."""

        availability = await self.detect()
        if not availability.available:
            return ProtocolValidationResult(
                protocol=configuration.connection.protocol,
                validator=self.name,
                state="validator_missing",
                valid=None,
                generated_config_label="generated_validation_unavailable",
                error=availability.error,
                checked_at=datetime.now(UTC),
            )
        _ = context
        return ProtocolValidationResult(
            protocol=configuration.connection.protocol,
            validator=self.name,
            state="validator_unsupported",
            valid=None,
            binary=availability.binary,
            binary_label=availability.label,
            version=availability.version,
            generated_config_label="generated_validation_unavailable",
            error=(
                "Use `xsa config build --validate` for Xray static validation until "
                "protocol-neutral Xray config generation is centralized."
            ),
            checked_at=datetime.now(UTC),
        )
