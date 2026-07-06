from __future__ import annotations

from xray_subscription_analyzer.request_profiles import get_profile, list_profiles


def test_builtin_profiles_are_data_driven() -> None:
    names = {profile.name for profile in list_profiles()}

    assert {"generic", "happ", "incy"} <= names
    assert get_profile("generic").accept == "*/*"
    assert get_profile("happ").user_agent is None
