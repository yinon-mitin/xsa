"""Data-driven request profiles.

The built-ins intentionally avoid invented client User-Agent values. Real captured
profiles can be imported later through the professional workflow.
"""

from __future__ import annotations

from xray_subscription_analyzer.models import RequestProfile

BUILTIN_PROFILES: dict[str, RequestProfile] = {
    "generic": RequestProfile(
        name="generic",
        application="Generic Xray-compatible client",
        profile_revision="2026-07-06",
        accept="*/*",
        accept_encoding="gzip, deflate, br",
        evidence_note="Conservative generic HTTP subscription request profile.",
    ),
    "happ": RequestProfile(
        name="happ",
        application="Happ",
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
}


def list_profiles() -> list[RequestProfile]:
    """Return built-in profiles in stable order."""

    return [BUILTIN_PROFILES[name] for name in sorted(BUILTIN_PROFILES)]


def get_profile(name: str) -> RequestProfile:
    """Return a built-in profile by name."""

    return BUILTIN_PROFILES[name]
