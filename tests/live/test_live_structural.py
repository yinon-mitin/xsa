from __future__ import annotations

import os
import re
from pathlib import Path

import pytest

from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.models import PreservationStatus
from xray_subscription_analyzer.pipeline import inspect_input

pytestmark = pytest.mark.skipif(
    os.environ.get("XSA_RUN_LIVE_TESTS") != "1",
    reason="live tests require XSA_RUN_LIVE_TESTS=1",
)


@pytest.mark.asyncio
async def test_authorized_live_subscription_structural_preservation(tmp_path: Path) -> None:
    url = os.environ.get("XSA_TEST_SUBSCRIPTION_URL")
    if not url:
        pytest.skip("XSA_TEST_SUBSCRIPTION_URL is required for live tests")
    markdown_path = tmp_path / "live.md"
    json_path = tmp_path / "live.json"

    markdown_report = await inspect_input(
        url,
        profile_name="generic",
        output=markdown_path,
        output_format="markdown",
        config=AppConfig(),
        debug_fields=True,
        strict_preservation=True,
    )
    json_report = await inspect_input(
        url,
        profile_name="happ",
        output=json_path,
        output_format="json",
        config=AppConfig(),
        debug_fields=True,
        strict_preservation=True,
    )

    assert markdown_report.configurations
    assert json_report.configurations
    for configuration in markdown_report.configurations:
        assert configuration.connection.protocol
        if configuration.connection.address is not None:
            assert configuration.connection.port is not None
        if configuration.connection.protocol == "hysteria2":
            assert configuration.hysteria2 is not None
            assert configuration.hysteria2.server
            assert configuration.hysteria2.port is not None
            assert configuration.stream_settings is None
        else:
            assert configuration.stream_settings is not None
            assert configuration.stream_settings.network is not None
            assert configuration.stream_settings.security is not None
    reality_configs = [
        config
        for config in markdown_report.configurations
        if config.stream_settings and config.stream_settings.reality_settings
    ]
    assert reality_configs
    xhttp_configs = [
        config
        for config in markdown_report.configurations
        if config.stream_settings and config.stream_settings.xhttp_settings
    ]
    grpc_configs = [
        config
        for config in markdown_report.configurations
        if config.stream_settings and config.stream_settings.grpc_settings
    ]
    assert xhttp_configs
    assert grpc_configs
    hysteria2_configs = [
        config for config in markdown_report.configurations if config.hysteria2 is not None
    ]
    if hysteria2_configs:
        assert "Hysteria 2 TLS" in markdown_path.read_text(encoding="utf-8")
    assert markdown_path.is_file()
    assert json_path.is_file()
    markdown = markdown_path.read_text(encoding="utf-8")
    json_text = json_path.read_text(encoding="utf-8")
    token = url.rsplit("/", 1)[-1]
    assert token not in markdown
    assert token not in json_text
    assert not re.search(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        markdown,
        re.IGNORECASE,
    )
    assert all(
        record.status != PreservationStatus.DROPPED for record in markdown_report.field_diagnostics
    )
    assert all(
        record.status != PreservationStatus.DROPPED for record in json_report.field_diagnostics
    )
