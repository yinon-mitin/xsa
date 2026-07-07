"""Protected source-artifact collection for sensitive exports."""

from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, parse_qsl, unquote, urlsplit

from xray_subscription_analyzer.config import AppConfig
from xray_subscription_analyzer.decoders.base64 import maybe_decode_base64
from xray_subscription_analyzer.detectors.formats import detect_payload
from xray_subscription_analyzer.errors import ParsingError
from xray_subscription_analyzer.fetchers.http import fetch_url
from xray_subscription_analyzer.models import (
    DecodingStage,
    ExportFidelity,
    FetchResult,
    SourceInput,
)
from xray_subscription_analyzer.parsers.share_links import split_share_links
from xray_subscription_analyzer.parsers.xray_json import PROXY_PROTOCOLS
from xray_subscription_analyzer.pipeline import _profile_headers
from xray_subscription_analyzer.sources import classify_input, load_local_payload

LINK_FILE_SCHEMES = {
    "vless",
    "vmess",
    "trojan",
    "ss",
    "socks",
    "http",
    "https",
    "hysteria2",
    "hy2",
    "hysteria2+realm",
    "hysteria2+realm+http",
}


@dataclass(frozen=True)
class SourceItemArtifact:
    """One original item extracted from a decoded subscription payload."""

    index: int
    source_format: str
    text: str | None = None
    json_value: Any | None = None
    source_pointer: str | None = None
    display_name: str | None = None
    original_outbound: dict[str, Any] | None = None
    reconstructed_outbound: dict[str, Any] | None = None
    fidelity: ExportFidelity = ExportFidelity.UNAVAILABLE


@dataclass(frozen=True)
class SourceArtifacts:
    """Source-artifact bundle before parser normalization and report redaction."""

    source: SourceInput
    payload: bytes
    decoded_payload: bytes
    response_format: str
    final_format: str
    fetch: FetchResult | None = None
    decoding_stages: list[DecodingStage] = field(default_factory=list)
    source_items: list[SourceItemArtifact] = field(default_factory=list)
    original_client_config: dict[str, Any] | list[Any] | None = None
    globals: dict[str, Any] = field(default_factory=dict)


async def collect_source_artifacts(
    value: str,
    *,
    profile_name: str,
    config: AppConfig,
    user_agent: str | None = None,
) -> SourceArtifacts:
    """Collect protected source artifacts from one input."""

    source = classify_input(
        value,
        profile=profile_name,
        allow_private_sources=config.allow_private_sources,
    )
    fetch_result: FetchResult | None = None
    if source.kind == "url":
        payload, fetch_result = await fetch_url(
            value,
            source=source,
            headers=_profile_headers(profile_name, user_agent=user_agent),
            limits=config.limits,
            allow_private_sources=config.allow_private_sources,
        )
    else:
        payload = load_local_payload(value, source)

    response_format = detect_payload(payload).detected_type
    decoded_payload, stages = maybe_decode_base64(payload, limits=config.limits)
    final_format = detect_payload(decoded_payload).detected_type
    extraction_payload = decoded_payload if stages else payload
    items, client_config, globals_ = _extract_items(extraction_payload)
    return SourceArtifacts(
        source=source,
        payload=payload,
        decoded_payload=decoded_payload,
        response_format=response_format,
        final_format=final_format,
        fetch=fetch_result,
        decoding_stages=stages,
        source_items=items,
        original_client_config=client_config,
        globals=globals_,
    )


def _extract_items(payload: bytes) -> tuple[list[SourceItemArtifact], Any | None, dict[str, Any]]:
    text = payload.decode("utf-8", errors="replace")
    stripped = text.strip()
    if stripped.startswith(("{", "[")):
        try:
            document = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ParsingError(f"JSON payload could not be parsed for raw export: {exc}") from exc
        return _json_items(document)

    line_items = _line_link_items(text)
    if line_items:
        return line_items, None, {}
    links = split_share_links(text)
    return [_link_item(index, link) for index, link in enumerate(links, start=1)], None, {}


def _line_link_items(text: str) -> list[SourceItemArtifact]:
    items: list[SourceItemArtifact] = []
    saw_line_link = False
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parsed = urlsplit(stripped)
        if parsed.scheme.lower() not in LINK_FILE_SCHEMES:
            return []
        saw_line_link = True
        items.append(_link_item(len(items) + 1, stripped, source_text=line))
    return items if saw_line_link else []


def _json_items(document: Any) -> tuple[list[SourceItemArtifact], Any | None, dict[str, Any]]:
    items: list[SourceItemArtifact] = []
    globals_: dict[str, Any] = {}
    if isinstance(document, dict):
        for key in [
            "dns",
            "routing",
            "policy",
            "observatory",
            "burstObservatory",
            "log",
            "api",
            "inbounds",
        ]:
            if key in document:
                globals_[key] = document[key]
        outbounds = document.get("outbounds")
        if isinstance(outbounds, list):
            for raw_index, outbound in enumerate(outbounds):
                if not _is_proxy_outbound(outbound):
                    continue
                items.append(
                    SourceItemArtifact(
                        index=len(items) + 1,
                        source_format="xray_outbound_json",
                        json_value=outbound,
                        source_pointer=f"/outbounds/{raw_index}",
                        display_name=_display_from_outbound(outbound),
                        original_outbound=outbound,
                        fidelity=ExportFidelity.SEMANTIC_ORIGINAL,
                    )
                )
            return items, document, globals_
    if isinstance(document, list):
        for raw_index, item in enumerate(document):
            if _is_proxy_outbound(item):
                items.append(
                    SourceItemArtifact(
                        index=len(items) + 1,
                        source_format="xray_outbound_json",
                        json_value=item,
                        source_pointer=f"/{raw_index}",
                        display_name=_display_from_outbound(item),
                        original_outbound=item,
                        fidelity=ExportFidelity.SEMANTIC_ORIGINAL,
                    )
                )
    return items, document if isinstance(document, dict | list) else None, globals_


def _link_item(index: int, link: str, *, source_text: str | None = None) -> SourceItemArtifact:
    parsed = urlsplit(link)
    display_name = unquote(parsed.fragment) if parsed.fragment else None
    return SourceItemArtifact(
        index=index,
        source_format=f"{parsed.scheme.lower()}_uri",
        text=source_text if source_text is not None else link,
        display_name=display_name,
        reconstructed_outbound=reconstruct_outbound_from_share_link(link, index=index),
        fidelity=ExportFidelity.SOURCE_ITEM_ORIGINAL,
    )


def reconstruct_outbound_from_share_link(link: str, *, index: int) -> dict[str, Any]:
    """Create a best-effort Xray outbound from one compact share link."""

    parsed = urlsplit(link)
    scheme = parsed.scheme.lower()
    if scheme == "vless":
        return _vless_outbound(parsed, index)
    if scheme == "trojan":
        return _trojan_outbound(parsed, index)
    if scheme == "vmess":
        return _vmess_outbound(parsed, index)
    if scheme == "ss":
        return _shadowsocks_outbound(parsed, index)
    if scheme in {"hysteria2", "hy2", "hysteria2+realm", "hysteria2+realm+http"}:
        return _hysteria2_reconstructed_config(parsed, index)
    if scheme in {"socks", "http", "https"}:
        return _simple_proxy_outbound(parsed, index, scheme=scheme)
    return {"protocol": scheme or "unsupported", "tag": f"proxy-{index:03d}"}


def _hysteria2_reconstructed_config(parsed: Any, index: int) -> dict[str, Any]:
    query = _query(parsed.query)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    userinfo, host, port_expression = _split_authority(parsed.netloc)
    auth = unquote(userinfo) if userinfo else query.get("auth")
    server = host or parsed.hostname or ""
    if port_expression:
        server = f"{server}:{port_expression}"
    config: dict[str, Any] = {
        "_xsa_export_metadata": {
            "fidelity": "reconstructed",
            "artifact_kind": "reconstructed_hysteria2_client_config",
            "source_scheme": parsed.scheme.lower(),
            "index": index,
        },
        "server": server,
    }
    if auth:
        config["auth"] = auth
    tls = _drop_none(
        {
            "sni": query.get("sni"),
            "insecure": _bool_or_original(query.get("insecure")),
            "pinSHA256": query.get("pinSHA256"),
            "ca": query.get("ca"),
            "clientCertificate": query.get("clientCertificate"),
            "clientKey": query.get("clientKey"),
        }
    )
    if tls:
        config["tls"] = tls
    if "obfs" in query or "obfs-password" in query:
        obfs_type = query.get("obfs")
        obfs = _drop_none({"type": obfs_type})
        selector = _drop_none(
            {
                "password": query.get("obfs-password"),
                "minPacketSize": _int_or_original(query.get("minPacketSize")),
                "maxPacketSize": _int_or_original(query.get("maxPacketSize")),
            }
        )
        if obfs_type and selector:
            obfs[obfs_type] = selector
        elif selector:
            obfs["parameters"] = selector
        config["obfs"] = obfs
    if "fastOpen" in query:
        config["fastOpen"] = _bool_or_original(query.get("fastOpen"))
    if "lazy" in query:
        config["lazy"] = _bool_or_original(query.get("lazy"))
    unknown = [
        {"key": key, "value": value}
        for key, value in pairs
        if key
        not in {
            "auth",
            "sni",
            "insecure",
            "pinSHA256",
            "ca",
            "clientCertificate",
            "clientKey",
            "obfs",
            "obfs-password",
            "minPacketSize",
            "maxPacketSize",
            "fastOpen",
            "lazy",
        }
    ]
    if unknown:
        config["xsaUnknownQueryParameters"] = unknown
    return config


def _vless_outbound(parsed: Any, index: int) -> dict[str, Any]:
    query = _query(parsed.query)
    address = parsed.hostname
    port = parsed.port
    user: dict[str, Any] = {"id": unquote(parsed.username or "")}
    for source_key, target_key in [("encryption", "encryption"), ("flow", "flow")]:
        if source_key in query:
            user[target_key] = query[source_key]
    return _proxy_outbound(
        protocol="vless",
        tag=_tag(parsed, index),
        settings={"vnext": [{"address": address, "port": port, "users": [user]}]},
        stream_settings=_stream_settings(query),
    )


def _trojan_outbound(parsed: Any, index: int) -> dict[str, Any]:
    query = _query(parsed.query)
    return _proxy_outbound(
        protocol="trojan",
        tag=_tag(parsed, index),
        settings={
            "servers": [
                {
                    "address": parsed.hostname,
                    "port": parsed.port,
                    "password": unquote(parsed.username or ""),
                }
            ]
        },
        stream_settings=_stream_settings(query),
    )


def _vmess_outbound(parsed: Any, index: int) -> dict[str, Any]:
    payload = _base64_text(parsed.netloc + parsed.path)
    document: dict[str, Any] = {}
    if payload:
        try:
            loaded = json.loads(payload)
            if isinstance(loaded, dict):
                document = loaded
        except json.JSONDecodeError:
            document = {}
    network = str(document.get("net") or "tcp")
    security = str(document.get("tls") or "none")
    stream: dict[str, Any] = {"network": network, "security": security}
    if security == "tls":
        stream["tlsSettings"] = _drop_none(
            {"serverName": document.get("sni"), "allowInsecure": document.get("allowInsecure")}
        )
    if network == "grpc":
        stream["grpcSettings"] = _drop_none({"serviceName": document.get("path")})
    elif network == "ws":
        stream["wsSettings"] = _drop_none(
            {"path": document.get("path"), "headers": {"Host": document.get("host")}}
        )
    elif network == "tcp":
        stream["tcpSettings"] = {"header": {"type": document.get("type")}}
    return _proxy_outbound(
        protocol="vmess",
        tag=_tag(parsed, index) or str(document.get("ps") or f"proxy-{index:03d}"),
        settings={
            "vnext": [
                {
                    "address": document.get("add"),
                    "port": _int_or_original(document.get("port")),
                    "users": [
                        {
                            "id": document.get("id"),
                            "alterId": _int_or_original(document.get("aid")),
                            "security": document.get("scy"),
                        }
                    ],
                }
            ]
        },
        stream_settings=stream,
    )


def _shadowsocks_outbound(parsed: Any, index: int) -> dict[str, Any]:
    host = parsed.hostname
    port = parsed.port
    method: str | None = None
    password: str | None = None
    if parsed.username:
        decoded_userinfo = _base64_text(parsed.username) or unquote(parsed.username)
        if ":" in decoded_userinfo:
            method, password = decoded_userinfo.split(":", 1)
    else:
        decoded = _base64_text(parsed.netloc.split("@", 1)[0])
        if decoded and "@" in decoded:
            userinfo, endpoint = decoded.rsplit("@", 1)
            if ":" in endpoint:
                host, raw_port = endpoint.rsplit(":", 1)
                port = _int_or_original(raw_port)
            if ":" in userinfo:
                method, password = userinfo.split(":", 1)
    return _proxy_outbound(
        protocol="shadowsocks",
        tag=_tag(parsed, index),
        settings={
            "servers": [{"address": host, "port": port, "method": method, "password": password}]
        },
        stream_settings={"network": "tcp", "security": "none"},
    )


def _simple_proxy_outbound(parsed: Any, index: int, *, scheme: str) -> dict[str, Any]:
    protocol = "socks" if scheme == "socks" else "http"
    security = "tls" if scheme == "https" else "none"
    settings_key = "servers"
    server = {
        "address": parsed.hostname,
        "port": parsed.port,
        "users": [],
    }
    if parsed.username or parsed.password:
        server["users"] = [
            {
                "user": unquote(parsed.username or ""),
                "pass": unquote(parsed.password or ""),
            }
        ]
    return _proxy_outbound(
        protocol=protocol,
        tag=_tag(parsed, index),
        settings={settings_key: [server]},
        stream_settings={"network": "tcp", "security": security},
    )


def _proxy_outbound(
    *,
    protocol: str,
    tag: str,
    settings: dict[str, Any],
    stream_settings: dict[str, Any],
) -> dict[str, Any]:
    return {
        "protocol": protocol,
        "tag": tag,
        "settings": settings,
        "streamSettings": stream_settings,
        "mux": {"enabled": False},
    }


def _stream_settings(query: dict[str, str]) -> dict[str, Any]:
    network = query.get("type") or "tcp"
    security = query.get("security") or ("tls" if "sni" in query else "none")
    result: dict[str, Any] = {"network": network, "security": security}
    if security == "reality":
        result["realitySettings"] = _drop_none(
            {
                "serverName": query.get("sni"),
                "fingerprint": query.get("fp"),
                "publicKey": query.get("pbk"),
                "shortId": query.get("sid"),
                "spiderX": query.get("spx"),
            }
        )
    elif security == "tls":
        result["tlsSettings"] = _drop_none({"serverName": query.get("sni")})

    if network == "xhttp":
        result["xhttpSettings"] = _xhttp_settings(query)
    elif network == "grpc":
        result["grpcSettings"] = _drop_none(
            {
                "serviceName": query.get("serviceName"),
                "authority": query.get("authority"),
                "mode": query.get("mode"),
            }
        )
    elif network == "ws":
        result["wsSettings"] = _drop_none(
            {"path": query.get("path"), "headers": {"Host": query.get("host")}}
        )
    elif network == "tcp":
        result["tcpSettings"] = {"header": {"type": query.get("headerType", "none")}}
    return result


def _xhttp_settings(query: dict[str, str]) -> dict[str, Any]:
    mapping: dict[str, Any] = {
        "mode": query.get("mode"),
        "host": query.get("host"),
        "path": query.get("path"),
        "noGRPCHeader": query.get("noGRPCHeader"),
        "scMaxBufferedPosts": query.get("scMaxBufferedPosts"),
        "scMaxEachPostBytes": query.get("scMaxEachPostBytes"),
        "scMinPostsIntervalMs": query.get("scMinPostsIntervalMs"),
        "scStreamUpServerSecs": query.get("scStreamUpServerSecs"),
        "xPaddingBytes": query.get("xPaddingBytes"),
    }
    if "extra" in query:
        extra: dict[str, Any] = {"original": query["extra"]}
        decoded = _decode_json_string(query["extra"])
        if decoded is not None:
            extra["decoded"] = decoded
        mapping["extra"] = extra
    return _drop_none(mapping)


def _decode_json_string(value: str) -> Any | None:
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return None


def _query(query_string: str) -> dict[str, str]:
    return {
        key: values[-1] if values else ""
        for key, values in parse_qs(query_string, keep_blank_values=True).items()
    }


def _split_authority(netloc: str) -> tuple[str | None, str | None, str | None]:
    authority = netloc
    userinfo: str | None = None
    if "@" in authority:
        userinfo, authority = authority.rsplit("@", 1)
    if authority.startswith("["):
        closing = authority.find("]")
        if closing == -1:
            return userinfo, None, None
        host = authority[1:closing]
        remainder = authority[closing + 1 :]
        return userinfo, host, remainder[1:] if remainder.startswith(":") else None
    if ":" not in authority:
        return userinfo, authority or None, None
    host, port_expression = authority.rsplit(":", 1)
    return userinfo, host or None, port_expression or None


def _bool_or_original(value: str | None) -> bool | str | None:
    if value is None:
        return None
    lowered = value.lower()
    if lowered in {"1", "true", "yes"}:
        return True
    if lowered in {"0", "false", "no"}:
        return False
    return value


def _tag(parsed: Any, index: int) -> str:
    label = unquote(parsed.fragment) if parsed.fragment else ""
    return label or f"proxy-{index:03d}"


def _is_proxy_outbound(value: Any) -> bool:
    return isinstance(value, dict) and str(value.get("protocol", "")).lower() in PROXY_PROTOCOLS


def _display_from_outbound(value: dict[str, Any]) -> str | None:
    tag = value.get("tag")
    return tag if isinstance(tag, str) else None


def _drop_none(value: dict[str, Any]) -> dict[str, Any]:
    return {key: item for key, item in value.items() if item is not None}


def _int_or_original(value: Any) -> Any:
    try:
        return int(value)
    except (TypeError, ValueError):
        return value


def _base64_text(value: str) -> str | None:
    padded = value + "=" * (-len(value) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
