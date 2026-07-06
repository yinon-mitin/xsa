"""Typed application errors and CLI exit codes."""

from __future__ import annotations

from enum import IntEnum


class ExitCode(IntEnum):
    """Stable process exit codes."""

    OK = 0
    USAGE = 2
    SOURCE = 10
    FETCH = 20
    DECODE = 30
    PARSE = 40
    NORMALIZE = 50
    VALIDATE = 60
    SECURITY = 70
    STORAGE = 80
    INTERNAL = 90


class XsaError(Exception):
    """Base class for actionable XSA failures."""

    exit_code: ExitCode = ExitCode.INTERNAL


class SourceConfigurationError(XsaError):
    """Raised when a supplied source cannot be accepted."""

    exit_code = ExitCode.SOURCE


class FetchError(XsaError):
    """Raised for bounded HTTP fetching failures."""

    exit_code = ExitCode.FETCH


class SsrfProtectionError(XsaError):
    """Raised when a URL violates default SSRF protections."""

    exit_code = ExitCode.SECURITY


class DecodingError(XsaError):
    """Raised when a payload cannot be safely decoded."""

    exit_code = ExitCode.DECODE


class ParsingError(XsaError):
    """Raised when a payload cannot be parsed."""

    exit_code = ExitCode.PARSE


class StorageError(XsaError):
    """Raised for workspace persistence failures."""

    exit_code = ExitCode.STORAGE


class SensitiveExportError(XsaError):
    """Raised when an explicit sensitive export safeguard is not satisfied."""

    exit_code = ExitCode.SECURITY


class FieldPreservationError(XsaError):
    """Raised when strict field preservation diagnostics find dropped fields."""

    exit_code = ExitCode.VALIDATE
