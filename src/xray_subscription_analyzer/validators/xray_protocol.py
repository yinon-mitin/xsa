"""Protocol-neutral wrapper for Xray-core validation."""

from __future__ import annotations

import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.generators.protocol_configs import (
    GenerationError,
    XrayConfigGenerator,
)
from xray_subscription_analyzer.models import (
    GenerationContext,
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

    def __init__(self, *, config: AppConfig, artifacts: Any | None = None) -> None:
        self.config = config
        self.artifacts = artifacts
        self.generator = XrayConfigGenerator()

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
        """Generate and validate one isolated Xray client config."""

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
        try:
            generated = self.generator.generate_validation_config(
                configuration,
                GenerationContext(purpose="validation"),
                artifacts=self.artifacts,
            )
        except (GenerationError, ValueError) as exc:
            return ProtocolValidationResult(
                protocol=configuration.connection.protocol,
                validator=self.name,
                state="generated_config_failed",
                valid=False,
                binary=availability.binary,
                binary_label=availability.label,
                version=availability.version,
                generated_config_label="generated_validation_unavailable",
                diagnostic_category=exc.__class__.__name__,
                error=exc.__class__.__name__,
                checked_at=datetime.now(UTC),
            )
        with tempfile.TemporaryDirectory(prefix="xsa-xray-validate-") as directory_name:
            directory = Path(directory_name)
            os.chmod(directory, 0o700)
            config_path = directory / "config.json"
            descriptor = os.open(config_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(generated.content.get_secret_value().encode("utf-8"))
                handle.flush()
                os.fsync(handle.fileno())
            binary = xray.XrayBinary(
                path=Path(availability.binary or ""),
                label=availability.label or "system",
            )
            results = xray.validate_config_file(
                config_path,
                binaries=[binary],
                timeout_seconds=context.timeout_seconds,
            )
        if not results:
            return ProtocolValidationResult(
                protocol=configuration.connection.protocol,
                validator=self.name,
                state="indeterminate",
                valid=None,
                binary=availability.binary,
                binary_label=availability.label,
                version=availability.version,
                generated_config_label="generated_validation_unavailable",
                error="NoValidationResult",
                checked_at=datetime.now(UTC),
            )
        result = results[0]
        state: Literal["valid", "timeout", "invalid"] = (
            "valid" if result.valid else "timeout" if result.timed_out else "invalid"
        )
        return ProtocolValidationResult(
            protocol=configuration.connection.protocol,
            validator=self.name,
            state=state,
            valid=result.valid,
            binary=result.binary,
            binary_label=result.label,
            version=result.version,
            duration_ms=result.duration_ms,
            diagnostic_category="ok" if result.valid else result.error or "validation_failed",
            stdout=result.stdout,
            stderr=result.stderr,
            checked_at=datetime.now(UTC),
            generated_config_label="generated_validated"
            if result.valid
            else "generated_validation_unavailable",
            error=result.error,
        )
