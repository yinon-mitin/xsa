"""Data-driven request profiles.

The built-ins intentionally avoid invented client User-Agent values. Real captured
profiles can be imported later through the professional workflow.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, date, datetime
from pathlib import Path

from xray_subscription_analyzer.models import RequestProfile

PROFILE_STORE = Path(".xsa-profiles")
SENSITIVE_HEADER_RE = re.compile(r"authorization|cookie|hwid|device|token|secret", re.IGNORECASE)
STALE_AFTER_DAYS = 180

BUILTIN_PROFILES: dict[str, RequestProfile] = {
    "generic": RequestProfile(
        name="generic",
        application="Generic Xray-compatible client",
        platform=None,
        application_version=None,
        profile_revision="2026-07-06",
        accept="*/*",
        accept_encoding="gzip, deflate, br",
        evidence_note="Conservative generic HTTP subscription request profile.",
    ),
    "xray": RequestProfile(
        name="xray",
        application="Xray-compatible client",
        platform=None,
        application_version=None,
        profile_revision="2026-07-06",
        accept="*/*",
        accept_encoding="gzip, deflate, br",
        evidence_note="Generic Xray request-profile emulation without client-specific identity.",
        unknown_behavior=["exact client User-Agent", "client-version-specific headers"],
    ),
    "happ": RequestProfile(
        name="happ",
        application="Happ",
        platform=None,
        application_version=None,
        profile_revision="2026-07-06",
        accept="*/*",
        accept_encoding="gzip, deflate, br",
        evidence_note="Placeholder registry entry. Exact Happ headers require local verification.",
        unknown_behavior=[
            "exact User-Agent",
            "device-identity headers",
            "version-specific headers",
        ],
    ),
    "incy": RequestProfile(
        name="incy",
        application="INCY",
        platform=None,
        application_version=None,
        profile_revision="2026-07-06",
        accept="*/*",
        accept_encoding="gzip, deflate, br",
        evidence_note="Placeholder registry entry. Exact INCY headers require local verification.",
        unknown_behavior=[
            "exact User-Agent",
            "device-identity headers",
            "version-specific headers",
        ],
    ),
    "custom": RequestProfile(
        name="custom",
        application="Custom controlled client",
        platform=None,
        application_version=None,
        profile_revision="local",
        accept="*/*",
        accept_encoding="gzip, deflate",
        evidence_note=(
            "Local custom request-profile emulation. Import a controlled capture to override."
        ),
        unknown_behavior=["all behavior until a local capture is imported"],
    ),
}


def list_profiles() -> list[RequestProfile]:
    """Return built-in and imported profiles in stable order."""

    profiles = {name: _with_stale(profile) for name, profile in BUILTIN_PROFILES.items()}
    profiles.update({profile.name: _with_stale(profile) for profile in _load_custom_profiles()})
    return [profiles[name] for name in sorted(profiles)]


def get_profile(name: str) -> RequestProfile:
    """Return a profile by name."""

    for profile in list_profiles():
        if profile.name == name:
            return profile
    raise KeyError(name)


def import_profile_capture(path: Path, *, store: Path = PROFILE_STORE) -> RequestProfile:
    """Import a safe request-profile capture from a controlled local source."""

    payload = json.loads(path.read_text(encoding="utf-8"))
    capture = payload.get("profile", payload)
    if not isinstance(capture, dict):
        raise ValueError("Profile capture must be a JSON object.")
    headers = _headers_from_capture(capture)
    name = _required_string(capture, "name")
    profile = RequestProfile(
        name=name,
        application=_required_string(capture, "application"),
        platform=_optional_string(capture.get("platform")),
        application_version=_optional_string(capture.get("application_version")),
        profile_revision=_required_string(capture, "profile_revision"),
        user_agent=_optional_string(capture.get("user_agent")),
        accept=_optional_string(capture.get("accept")),
        accept_encoding=_optional_string(capture.get("accept_encoding")),
        accept_language=_optional_string(capture.get("accept_language")),
        headers=headers,
        http_version_preference=capture.get("http_version_preference", "any"),
        verification_method=_required_string(capture, "verification_method"),
        verification_date=_optional_string(capture.get("verification_date")),
        evidence_note=_required_string(capture, "evidence_note"),
        stale=False,
        deprecated=bool(capture.get("deprecated", False)),
        unknown_behavior=[
            str(item) for item in capture.get("unknown_behavior", []) if str(item).strip()
        ],
    )
    store.mkdir(parents=True, exist_ok=True)
    target = store / f"{_safe_profile_filename(profile.name)}.json"
    target.write_text(profile.model_dump_json(indent=2), encoding="utf-8")
    target.chmod(0o600)
    return _with_stale(profile)


def profile_warnings(profile: RequestProfile) -> list[str]:
    """Return user-facing safety warnings for a profile."""

    warnings: list[str] = []
    if not profile.verification_date:
        warnings.append("unverified request-profile emulation")
    if profile.stale:
        warnings.append("stale request-profile emulation")
    if profile.unknown_behavior:
        warnings.append("unknown behavior: " + ", ".join(profile.unknown_behavior))
    return warnings


def _load_custom_profiles(store: Path = PROFILE_STORE) -> list[RequestProfile]:
    if not store.exists():
        return []
    profiles: list[RequestProfile] = []
    for path in sorted(store.glob("*.json")):
        try:
            profiles.append(RequestProfile.model_validate_json(path.read_text(encoding="utf-8")))
        except ValueError:
            continue
    return profiles


def _headers_from_capture(capture: dict[str, object]) -> dict[str, str]:
    raw_headers = capture.get("headers", {})
    if not isinstance(raw_headers, dict):
        raise ValueError("headers must be an object.")
    headers: dict[str, str] = {}
    for key, value in raw_headers.items():
        header_name = str(key).strip()
        if not header_name:
            continue
        if SENSITIVE_HEADER_RE.search(header_name):
            raise ValueError(f"Sensitive header is not allowed in request profiles: {header_name}")
        headers[header_name] = str(value)
    return headers


def _required_string(capture: dict[str, object], key: str) -> str:
    value = capture.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Profile capture must include non-empty {key}.")
    return value.strip()


def _optional_string(value: object) -> str | None:
    return value if isinstance(value, str) and value.strip() else None


def _safe_profile_filename(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", name).strip("-") or "profile"


def _with_stale(profile: RequestProfile) -> RequestProfile:
    if not profile.verification_date:
        return profile.model_copy(update={"stale": False})
    try:
        parsed = date.fromisoformat(profile.verification_date)
    except ValueError:
        return profile.model_copy(update={"stale": True})
    age = (datetime.now(UTC).date() - parsed).days
    return profile.model_copy(update={"stale": age > STALE_AFTER_DAYS})
