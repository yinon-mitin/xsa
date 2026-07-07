"""Protocol-aware sensitive configuration generation."""

from __future__ import annotations

from typing import Literal, cast

import orjson
import yaml
from pydantic import SecretStr

from xray_subscription_analyzer.models import (
    ExportFidelity,
    GeneratedProtocolConfig,
    GenerationContext,
    NormalizedConfiguration,
)
from xray_subscription_analyzer.validators.hysteria2 import build_hysteria2_client_config


class GenerationError(ValueError):
    """Raised when a protocol config cannot be generated from available artifacts."""


class ProtocolConfigGenerator:
    """Generate validation/runtime configs for one protocol family."""

    protocol: str

    def generate_validation_config(
        self,
        configuration: NormalizedConfiguration,
        context: GenerationContext,
        *,
        artifacts: object | None = None,
    ) -> GeneratedProtocolConfig:
        """Generate a validation config for one normalized configuration."""

        raise NotImplementedError

    def generate_runtime_config(
        self,
        configuration: NormalizedConfiguration,
        context: GenerationContext,
        *,
        artifacts: object | None = None,
    ) -> GeneratedProtocolConfig:
        """Generate a runtime config for one normalized configuration."""

        return self.generate_validation_config(configuration, context, artifacts=artifacts)


class XrayConfigGenerator(ProtocolConfigGenerator):
    """Generate isolated Xray client configs from protected source artifacts."""

    protocol = "xray-compatible"

    def generate_validation_config(
        self,
        configuration: NormalizedConfiguration,
        context: GenerationContext,
        *,
        artifacts: object | None = None,
    ) -> GeneratedProtocolConfig:
        """Generate one per-server Xray client config with credentials preserved."""

        item = _artifact_for_configuration(configuration, artifacts)
        if item is None:
            raise GenerationError("No source artifact is available for this configuration.")
        outbound = getattr(item, "original_outbound", None) or getattr(
            item,
            "reconstructed_outbound",
            None,
        )
        if not isinstance(outbound, dict):
            raise GenerationError("No Xray outbound artifact is available for this configuration.")
        if not _is_xray_outbound(outbound):
            raise GenerationError("Source artifact is not an Xray-compatible outbound.")
        if artifacts is None:
            raise GenerationError("No source artifact bundle is available.")
        payload = _single_client_config(
            artifacts,
            outbound,
            index=int(getattr(item, "index", 0)),
        )
        if context.local_socks_port is not None:
            inbounds = payload.get("inbounds")
            if isinstance(inbounds, list):
                for inbound in inbounds:
                    if isinstance(inbound, dict) and inbound.get("tag") == "xsa-local-socks":
                        inbound["port"] = context.local_socks_port
        content = orjson.dumps(payload, option=orjson.OPT_INDENT_2).decode("utf-8")
        return GeneratedProtocolConfig(
            protocol=configuration.connection.protocol,
            format="json",
            purpose=context.purpose,
            content=SecretStr(content),
            source_fidelity=_fidelity(item),
            generated_defaults={
                "local_socks_inbound": True,
                "direct_outbound": True,
                "block_outbound": True,
            },
            warnings=[
                "Generated client configuration is reconstructed for validation; "
                "share links may omit complete client policy."
            ],
        )


class Hysteria2ConfigGenerator(ProtocolConfigGenerator):
    """Generate Hysteria 2 client YAML from normalized Hysteria settings."""

    protocol = "hysteria2"

    def generate_validation_config(
        self,
        configuration: NormalizedConfiguration,
        context: GenerationContext,
        *,
        artifacts: object | None = None,
    ) -> GeneratedProtocolConfig:
        """Generate one Hysteria 2 YAML config."""

        _ = artifacts
        payload = build_hysteria2_client_config(configuration, include_local_mode=True)
        if context.local_socks_port is not None:
            socks5 = payload.setdefault("socks5", {})
            if isinstance(socks5, dict):
                socks5["listen"] = f"127.0.0.1:{context.local_socks_port}"
        return GeneratedProtocolConfig(
            protocol="hysteria2",
            format="yaml",
            purpose=context.purpose,
            content=SecretStr(yaml.safe_dump(payload, sort_keys=False, allow_unicode=True)),
            source_fidelity="reconstructed",
            generated_defaults={"local_socks_listener": True},
            warnings=[
                "Generated Hysteria 2 config is reconstructed for validation; URI inputs "
                "may omit full client policy."
            ],
        )


def generator_for_protocol(protocol: str) -> ProtocolConfigGenerator | None:
    """Return the generator for one normalized protocol."""

    normalized = protocol.lower()
    if normalized in {"vless", "vmess", "trojan", "shadowsocks", "socks", "http"}:
        return XrayConfigGenerator()
    if normalized == "hysteria2":
        return Hysteria2ConfigGenerator()
    return None


def _artifact_for_configuration(
    configuration: NormalizedConfiguration,
    artifacts: object | None,
) -> object | None:
    if artifacts is None:
        return None
    pointer = configuration.source_faithful.get("_source_pointer")
    for item in getattr(artifacts, "source_items", []):
        if getattr(item, "source_pointer", None) and item.source_pointer == pointer:
            return cast(object, item)
    if isinstance(pointer, str) and pointer.startswith("/links/"):
        try:
            link_index = int(pointer.rsplit("/", 1)[1]) + 1
        except ValueError:
            return None
        for item in getattr(artifacts, "source_items", []):
            if getattr(item, "index", None) == link_index:
                return cast(object, item)
    return None


def _is_xray_outbound(value: dict[str, object]) -> bool:
    return value.get("protocol") in {"vless", "vmess", "trojan", "shadowsocks", "socks", "http"}


def _single_client_config(
    artifacts: object,
    outbound: dict[str, object],
    *,
    index: int,
) -> dict[str, object]:
    client = _base_client(artifacts)
    proxy = dict(outbound)
    proxy.setdefault("tag", f"proxy-{index:03d}")
    client["outbounds"] = [proxy, _direct_outbound(), _block_outbound()]
    return client


def _base_client(artifacts: object) -> dict[str, object]:
    globals_ = getattr(artifacts, "globals", {})
    client: dict[str, object] = {
        "_xsa_export_metadata": {
            "label": "generated client configuration",
            "fidelity": ExportFidelity.GENERATED.value,
        },
        "log": globals_.get("log", {"loglevel": "warning"}) if isinstance(globals_, dict) else {},
        "inbounds": [
            {
                "tag": "xsa-local-socks",
                "listen": "127.0.0.1",
                "port": 10808,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True},
            }
        ],
    }
    if isinstance(globals_, dict):
        for key in ["dns", "routing", "policy", "observatory", "burstObservatory"]:
            if key in globals_:
                client[key] = globals_[key]
    return client


def _direct_outbound() -> dict[str, str]:
    return {"protocol": "freedom", "tag": "direct"}


def _block_outbound() -> dict[str, str]:
    return {"protocol": "blackhole", "tag": "block"}


def _fidelity(
    item: object,
) -> Literal["original", "semantic_original", "reconstructed", "generated"]:
    if getattr(item, "original_outbound", None) is not None:
        if getattr(item, "fidelity", None) == ExportFidelity.SEMANTIC_ORIGINAL:
            return "semantic_original"
        return "original"
    if getattr(item, "reconstructed_outbound", None) is not None:
        return "reconstructed"
    return "generated"
