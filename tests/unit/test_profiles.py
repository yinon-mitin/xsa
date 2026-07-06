from __future__ import annotations

import json
from pathlib import Path

import pytest

from xray_subscription_analyzer.pipeline import _profile_headers
from xray_subscription_analyzer.request_profiles import (
    get_profile,
    import_profile_capture,
    list_profiles,
    profile_warnings,
)


def test_builtin_profiles_are_data_driven() -> None:
    names = {profile.name for profile in list_profiles()}

    assert {"generic", "happ", "incy"} <= names
    assert {"xray", "custom"} <= names
    assert get_profile("generic").accept == "*/*"
    assert get_profile("happ").user_agent is None


def test_profile_import_and_custom_lookup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    capture = tmp_path / "capture.json"
    capture.write_text(
        json.dumps(
            {
                "name": "controlled-profile",
                "application": "Controlled Client",
                "platform": "linux",
                "application_version": "1.2.3",
                "profile_revision": "capture-1",
                "user_agent": "ControlledClient/1.2.3",
                "headers": {"X-Controlled-Test": "yes"},
                "http_version_preference": "http2",
                "verification_method": "local reverse proxy",
                "verification_date": "2026-07-01",
                "evidence_note": "Captured from infrastructure owned by the user.",
            }
        ),
        encoding="utf-8",
    )

    imported = import_profile_capture(capture)
    loaded = get_profile("controlled-profile")

    assert imported.name == "controlled-profile"
    assert loaded.headers == {"X-Controlled-Test": "yes"}
    assert loaded.user_agent == "ControlledClient/1.2.3"
    assert profile_warnings(loaded) == []


def test_profile_import_rejects_sensitive_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    capture = tmp_path / "capture.json"
    capture.write_text(
        json.dumps(
            {
                "name": "bad",
                "application": "Bad",
                "profile_revision": "1",
                "headers": {"Authorization": "secret"},
                "verification_method": "controlled test",
                "evidence_note": "bad",
            }
        ),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Sensitive header"):
        import_profile_capture(capture)


def test_stale_profile_warning(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    capture = tmp_path / "capture.json"
    capture.write_text(
        json.dumps(
            {
                "name": "old-profile",
                "application": "Controlled Client",
                "profile_revision": "old",
                "headers": {},
                "verification_method": "controlled test",
                "verification_date": "2024-01-01",
                "evidence_note": "old local capture",
            }
        ),
        encoding="utf-8",
    )

    import_profile_capture(capture)
    loaded = get_profile("old-profile")

    assert "stale request-profile emulation" in profile_warnings(loaded)


def test_user_agent_override_does_not_invent_profile_user_agent() -> None:
    headers = _profile_headers("happ", user_agent="LocalOverride/1")

    assert headers["User-Agent"] == "LocalOverride/1"
    assert get_profile("happ").user_agent is None
