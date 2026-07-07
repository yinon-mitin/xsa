from __future__ import annotations

import base64
import json
import os
import stat
from pathlib import Path

import pytest

from xray_subscription_analyzer.artifacts import collect_source_artifacts
from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.errors import SensitiveExportError, StorageError
from xray_subscription_analyzer.exporters.client_config import build_client_configs
from xray_subscription_analyzer.exporters.raw import RawExportMode, export_source_artifacts

SAMPLE_UUID = "11111111-1111-4111-8111-111111111111"


def _share_link() -> str:
    return (
        f"vless://{SAMPLE_UUID}@edge.example.com:443?"
        "type=xhttp&security=reality&encryption=none&flow=xtls-rprx-vision"
        "&sni=front.example.com&fp=chrome&pbk=PUBLIC_KEY&sid=SHORT_ID"
        '&extra={"xmux":{"maxConnections":0},"xPaddingBytes":"32-64"}'
        "#Example"
    )


def _xray_document() -> dict[str, object]:
    return {
        "dns": {"servers": ["1.1.1.1", "8.8.8.8"], "disableCache": False},
        "outbounds": [
            {
                "protocol": "vless",
                "tag": "proxy",
                "settings": {
                    "vnext": [
                        {
                            "address": "edge.example.com",
                            "port": 443,
                            "users": [
                                {
                                    "id": SAMPLE_UUID,
                                    "encryption": "none",
                                    "flow": "",
                                }
                            ],
                        }
                    ]
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "reality",
                    "realitySettings": {"publicKey": "PUBLIC_KEY", "shortId": "SHORT_ID"},
                    "sockopt": {"tcpNoDelay": False, "mark": 0, "V6Only": False},
                    "xhttpSettings": {"extra": '{"xmux":{"maxConnections":0},"range":"32-64"}'},
                    "unknownStream": [],
                },
                "mux": {"enabled": False, "concurrency": 0, "unknownMux": {}},
                "unknownOutbound": "",
            },
            {"protocol": "freedom", "tag": "direct"},
        ],
    }


@pytest.mark.asyncio
async def test_raw_export_requires_sensitive_acknowledgement(tmp_path: Path) -> None:
    artifacts = await collect_source_artifacts(
        _share_link(),
        profile_name="generic",
        config=AppConfig(),
    )

    with pytest.raises(SensitiveExportError):
        export_source_artifacts(
            artifacts,
            mode=RawExportMode.ALL,
            output_dir=tmp_path / "raw",
            include_sensitive=False,
            yes=True,
            config=AppConfig(),
        )


@pytest.mark.asyncio
async def test_share_link_export_preserves_source_item_and_reconstructs_outbound(
    tmp_path: Path,
) -> None:
    encoded = base64.urlsafe_b64encode(_share_link().encode()).decode().rstrip("=")
    artifacts = await collect_source_artifacts(encoded, profile_name="generic", config=AppConfig())

    result = export_source_artifacts(
        artifacts,
        mode=RawExportMode.ALL,
        output_dir=tmp_path / "raw",
        include_sensitive=True,
        yes=True,
        config=AppConfig(),
    )

    source_item = result.output_dir / "source-items" / "001-source-item.txt"
    reconstructed = result.output_dir / "reconstructed-outbounds" / "001-configuration.json"
    manifest = json.loads((result.output_dir / "manifest.json").read_text())
    outbound = json.loads(reconstructed.read_text())
    assert source_item.read_text() == _share_link()
    assert not (result.output_dir / "original-outbounds").exists()
    assert manifest["configurations"][0]["fidelity"] == "reconstructed"
    assert manifest["configurations"][0]["original_outbound_file"] is None
    assert SAMPLE_UUID in source_item.read_text()
    assert outbound["settings"]["vnext"][0]["users"][0]["id"] == SAMPLE_UUID
    assert outbound["streamSettings"]["realitySettings"]["publicKey"] == "PUBLIC_KEY"
    assert (
        outbound["streamSettings"]["xhttpSettings"]["extra"]["decoded"]["xPaddingBytes"] == "32-64"
    )
    assert "edge.example.com" not in "".join(path.name for path in result.files)
    assert stat.S_IMODE(source_item.stat().st_mode) == 0o600
    assert stat.S_IMODE(result.output_dir.stat().st_mode) == 0o700


@pytest.mark.asyncio
async def test_link_file_raw_export_preserves_source_lines(tmp_path: Path) -> None:
    link_file = tmp_path / "configs.txt"
    link_file.write_text(f"  {_share_link()}  \n# ignored\n", encoding="utf-8")
    artifacts = await collect_source_artifacts(
        str(link_file),
        profile_name="generic",
        config=AppConfig(),
    )

    result = export_source_artifacts(
        artifacts,
        mode=RawExportMode.ALL,
        output_dir=tmp_path / "raw-link-file",
        include_sensitive=True,
        yes=True,
        config=AppConfig(),
    )

    source_item = result.output_dir / "source-items" / "001-source-item.txt"
    reconstructed = result.output_dir / "reconstructed-outbounds" / "001-configuration.json"
    manifest = json.loads((result.output_dir / "manifest.json").read_text())

    assert source_item.read_text(encoding="utf-8").startswith("  vless://")
    assert source_item.read_text(encoding="utf-8").endswith("  ")
    assert reconstructed.is_file()
    assert len(manifest["configurations"]) == 1
    assert manifest["configurations"][0]["fidelity"] == "reconstructed"


@pytest.mark.asyncio
async def test_json_export_preserves_original_outbound_values_and_order(tmp_path: Path) -> None:
    document = _xray_document()
    artifacts = await collect_source_artifacts(
        json.dumps(document),
        profile_name="generic",
        config=AppConfig(),
    )

    result = export_source_artifacts(
        artifacts,
        mode=RawExportMode.ALL,
        output_dir=tmp_path / "raw-json",
        include_sensitive=True,
        yes=True,
        config=AppConfig(),
    )

    original_path = result.output_dir / "original-outbounds" / "001-configuration.json"
    original = json.loads(original_path.read_text())
    manifest = json.loads((result.output_dir / "manifest.json").read_text())
    assert original == document["outbounds"][0]
    assert original["mux"]["enabled"] is False
    assert original["mux"]["concurrency"] == 0
    assert original["settings"]["vnext"][0]["users"][0]["flow"] == ""
    assert original["streamSettings"]["sockopt"]["V6Only"] is False
    assert original["streamSettings"]["unknownStream"] == []
    assert original["unknownOutbound"] == ""
    assert manifest["configurations"][0]["fidelity"] == "semantic_original"
    assert manifest["configurations"][0]["reconstructed_outbound_file"] is None
    assert manifest["raw_response_fidelity"] == "byte_exact_original"


@pytest.mark.asyncio
async def test_raw_export_refuses_overwrite_and_force_allows(tmp_path: Path) -> None:
    artifacts = await collect_source_artifacts(
        _share_link(), profile_name="generic", config=AppConfig()
    )
    export_source_artifacts(
        artifacts,
        mode=RawExportMode.SOURCE_ITEMS,
        output_dir=tmp_path / "raw",
        include_sensitive=True,
        yes=True,
        config=AppConfig(),
    )
    with pytest.raises(StorageError):
        export_source_artifacts(
            artifacts,
            mode=RawExportMode.SOURCE_ITEMS,
            output_dir=tmp_path / "raw",
            include_sensitive=True,
            yes=True,
            config=AppConfig(),
        )
    export_source_artifacts(
        artifacts,
        mode=RawExportMode.SOURCE_ITEMS,
        output_dir=tmp_path / "raw",
        include_sensitive=True,
        yes=True,
        force=True,
        config=AppConfig(),
    )


@pytest.mark.asyncio
async def test_raw_export_force_removes_stale_files(tmp_path: Path) -> None:
    first_artifacts = await collect_source_artifacts(
        "\n".join([_share_link(), _share_link().replace("#Example", "#Example2")]),
        profile_name="generic",
        config=AppConfig(),
    )
    second_artifacts = await collect_source_artifacts(
        _share_link(),
        profile_name="generic",
        config=AppConfig(),
    )
    output_dir = tmp_path / "raw"

    export_source_artifacts(
        first_artifacts,
        mode=RawExportMode.ALL,
        output_dir=output_dir,
        include_sensitive=True,
        yes=True,
        config=AppConfig(),
    )
    assert (output_dir / "source-items" / "002-source-item.txt").is_file()

    export_source_artifacts(
        second_artifacts,
        mode=RawExportMode.ALL,
        output_dir=output_dir,
        include_sensitive=True,
        yes=True,
        force=True,
        config=AppConfig(),
    )

    manifest = json.loads((output_dir / "manifest.json").read_text())
    assert len(manifest["configurations"]) == 1
    assert not (output_dir / "source-items" / "002-source-item.txt").exists()
    assert not (output_dir / "reconstructed-outbounds" / "002-configuration.json").exists()


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlink not supported")
@pytest.mark.asyncio
async def test_raw_export_refuses_symlink_output(tmp_path: Path) -> None:
    artifacts = await collect_source_artifacts(
        _share_link(), profile_name="generic", config=AppConfig()
    )
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)

    with pytest.raises(StorageError):
        export_source_artifacts(
            artifacts,
            mode=RawExportMode.ALL,
            output_dir=link,
            include_sensitive=True,
            yes=True,
            config=AppConfig(),
        )


@pytest.mark.asyncio
async def test_generated_client_config_is_labelled_generated(tmp_path: Path) -> None:
    artifacts = await collect_source_artifacts(
        _share_link(), profile_name="generic", config=AppConfig()
    )

    result = build_client_configs(
        artifacts,
        include_sensitive=True,
        yes=True,
        per_server=True,
        combined=True,
        output_dir=tmp_path / "configs",
        output=None,
        force=False,
        config=AppConfig(),
    )

    generated = json.loads((tmp_path / "configs" / "001-client-config.json").read_text())
    manifest = json.loads(result.manifest_path.read_text())
    assert generated["_xsa_export_metadata"]["label"] == "generated client configuration"
    assert generated["_xsa_export_metadata"]["fidelity"] == "generated"
    assert generated["outbounds"][0]["settings"]["vnext"][0]["users"][0]["id"] == SAMPLE_UUID
    assert manifest["fidelity"] == "generated"
    assert "Local SOCKS inbound" in manifest["generated_defaults"][0]


@pytest.mark.asyncio
async def test_generated_client_config_force_removes_stale_files(tmp_path: Path) -> None:
    first_artifacts = await collect_source_artifacts(
        "\n".join([_share_link(), _share_link().replace("#Example", "#Example2")]),
        profile_name="generic",
        config=AppConfig(),
    )
    second_artifacts = await collect_source_artifacts(
        _share_link(),
        profile_name="generic",
        config=AppConfig(),
    )
    output_dir = tmp_path / "configs"

    build_client_configs(
        first_artifacts,
        include_sensitive=True,
        yes=True,
        per_server=True,
        combined=False,
        output_dir=output_dir,
        output=None,
        force=False,
        config=AppConfig(),
    )
    (output_dir / "validation.json").write_text("[]", encoding="utf-8")
    assert (output_dir / "002-client-config.json").is_file()

    result = build_client_configs(
        second_artifacts,
        include_sensitive=True,
        yes=True,
        per_server=True,
        combined=False,
        output_dir=output_dir,
        output=None,
        force=True,
        config=AppConfig(),
    )

    manifest = json.loads(result.manifest_path.read_text())
    assert len(manifest["configurations"]) == 1
    assert not (output_dir / "002-client-config.json").exists()
    assert not (output_dir / "validation.json").exists()
