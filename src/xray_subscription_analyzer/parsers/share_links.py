"""Share-link splitting and VLESS parsing."""

from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from xray_subscription_analyzer.models import (
    ConnectionSettings,
    EvidenceRecord,
    EvidenceType,
    FieldState,
    MuxSettings,
    ParsedConfiguration,
    Provenance,
    StreamSettings,
    UnknownField,
)

LINK_RE = re.compile(r"(?P<link>\b(?:vless|vmess|trojan|ss|socks)://[^\s]+)", re.IGNORECASE)
VLESS_KNOWN_QUERY_KEYS = {
    "encryption",
    "flow",
    "security",
    "sni",
    "fp",
    "pbk",
    "sid",
    "spx",
    "type",
    "headerType",
    "host",
    "path",
    "mode",
    "serviceName",
    "authority",
    "extra",
}


def split_share_links(text: str) -> list[str]:
    """Extract proxy share links from mixed plaintext."""

    return [match.group("link").strip() for match in LINK_RE.finditer(text)]


def parse_share_links(text: str) -> list[ParsedConfiguration]:
    """Parse all supported share links in text."""

    configurations: list[ParsedConfiguration] = []
    for index, link in enumerate(split_share_links(text)):
        parsed = urlsplit(link)
        scheme = parsed.scheme.lower()
        if scheme == "vless":
            configurations.append(parse_vless_link(link, index=index))
        elif scheme == "trojan":
            configurations.append(parse_trojan_link(link, index=index))
        elif scheme == "vmess":
            parsed_vmess = parse_vmess_link(link, index=index)
            if parsed_vmess is not None:
                configurations.append(parsed_vmess)
        elif scheme == "ss":
            configurations.append(parse_shadowsocks_link(link, index=index))
    return configurations


def parse_vless_link(link: str, *, index: int = 0) -> ParsedConfiguration:
    """Parse one VLESS share link into a source-faithful configuration."""

    parsed = urlsplit(link)
    query = {
        key: values[-1] if values else ""
        for key, values in parse_qs(parsed.query, keep_blank_values=True).items()
    }
    pointer = f"/links/{index}"
    provenance = Provenance(source="share-link", source_pointer=pointer, parser="vless-link")
    display_name = unquote(parsed.fragment) if parsed.fragment else None
    security = query.get("security")
    network = query.get("type") or None
    stream_source = _stream_source(query)
    stream = StreamSettings(
        network=_record(network, provenance) if network is not None else None,
        security=_record(security, provenance) if security is not None else None,
        reality_settings=_reality_settings(query) if security == "reality" else None,
        tcp_settings=_tcp_settings(query) if network == "tcp" else None,
        grpc_settings=_grpc_settings(query) if network == "grpc" else None,
        xhttp_settings=_xhttp_settings(query) if network == "xhttp" else None,
        ws_settings=_ws_settings(query) if network == "ws" else None,
        source_faithful=stream_source,
        unknown_fields=_unknown_query_fields(query, pointer),
    )
    return ParsedConfiguration(
        parser_name="vless-link",
        source_pointer=pointer,
        source_faithful={
            "scheme": parsed.scheme,
            "host": parsed.hostname,
            "port": parsed.port,
            "query": _sanitize_mapping(query, sensitive={"pbk", "sid"}),
            "fragment": display_name,
        },
        connection=ConnectionSettings(
            protocol="vless",
            address=parsed.hostname,
            port=parsed.port,
            uuid_present=bool(parsed.username),
            encryption=query.get("encryption"),
            flow=query.get("flow"),
            source_display_name=display_name,
        ),
        stream_settings=stream,
        mux=MuxSettings(present=False),
        unknown_fields=_unknown_query_fields(query, pointer),
    )


def parse_trojan_link(link: str, *, index: int = 0) -> ParsedConfiguration:
    """Parse one Trojan share link."""

    parsed = urlsplit(link)
    query = _query_dict(parsed.query)
    pointer = f"/links/{index}"
    provenance = Provenance(source="share-link", source_pointer=pointer, parser="trojan-link")
    display_name = unquote(parsed.fragment) if parsed.fragment else None
    network = query.get("type") or "tcp"
    security = query.get("security") or "tls"
    stream = StreamSettings(
        network=_record(network, provenance),
        security=_record(security, provenance),
        tls_settings=_tls_settings(query) if security == "tls" else None,
        reality_settings=_reality_settings(query) if security == "reality" else None,
        tcp_settings=_tcp_settings(query) if network == "tcp" else None,
        grpc_settings=_grpc_settings(query) if network == "grpc" else None,
        xhttp_settings=_xhttp_settings(query) if network == "xhttp" else None,
        ws_settings=_ws_settings(query) if network == "ws" else None,
        source_faithful=_stream_source(query),
        unknown_fields=_unknown_query_fields(query, pointer),
    )
    return ParsedConfiguration(
        parser_name="trojan-link",
        source_pointer=pointer,
        source_faithful=_share_source(parsed, query, display_name),
        connection=ConnectionSettings(
            protocol="trojan",
            address=parsed.hostname,
            port=parsed.port,
            password_present=bool(parsed.username),
            source_display_name=display_name,
        ),
        stream_settings=stream,
        mux=MuxSettings(present=False),
        unknown_fields=_unknown_query_fields(query, pointer),
    )


def parse_vmess_link(link: str, *, index: int = 0) -> ParsedConfiguration | None:
    """Parse one VMess JSON share link."""

    parsed = urlsplit(link)
    payload = _base64_text(parsed.netloc + parsed.path)
    if payload is None:
        return None
    try:
        document = json.loads(payload)
    except json.JSONDecodeError:
        return None
    if not isinstance(document, dict):
        return None
    pointer = f"/links/{index}"
    provenance = Provenance(source="share-link", source_pointer=pointer, parser="vmess-link")
    network = str(document.get("net") or "tcp")
    security = str(document.get("tls") or "none")
    query = {str(key): str(value) for key, value in document.items() if value is not None}
    stream = StreamSettings(
        network=_record(network, provenance),
        security=_record(security, provenance),
        tls_settings={"serverName": document.get("sni"), "host": document.get("host")}
        if security == "tls"
        else None,
        tcp_settings={"header": {"type": document.get("type")}} if network == "tcp" else None,
        grpc_settings={"serviceName": document.get("path")} if network == "grpc" else None,
        ws_settings={"host": document.get("host"), "path": document.get("path")}
        if network == "ws"
        else None,
        source_faithful=_sanitize_mapping(document, sensitive={"id", "ps"}),
        unknown_fields=[],
    )
    return ParsedConfiguration(
        parser_name="vmess-link",
        source_pointer=pointer,
        source_faithful=_sanitize_mapping(document, sensitive={"id", "ps"}),
        connection=ConnectionSettings(
            protocol="vmess",
            address=_string_or_none(document.get("add")),
            port=_int_or_none(document.get("port")),
            uuid_present=bool(document.get("id")),
            encryption=_string_or_none(document.get("scy")),
            source_display_name=_string_or_none(document.get("ps")),
        ),
        stream_settings=stream,
        mux=MuxSettings(present=False),
        unknown_fields=[
            UnknownField(
                key=key,
                value=value,
                source_path=f"{pointer}/json/{key}",
                parent_path=f"{pointer}/json",
                parser_context="vmess-link",
            )
            for key, value in query.items()
            if key
            not in {
                "v",
                "ps",
                "add",
                "port",
                "id",
                "aid",
                "scy",
                "net",
                "type",
                "host",
                "path",
                "tls",
                "sni",
            }
        ],
    )


def parse_shadowsocks_link(link: str, *, index: int = 0) -> ParsedConfiguration:
    """Parse one Shadowsocks share link."""

    parsed = urlsplit(link)
    pointer = f"/links/{index}"
    display_name = unquote(parsed.fragment) if parsed.fragment else None
    host = parsed.hostname
    port = parsed.port
    method: str | None = None
    password_present = False
    if parsed.username:
        decoded_userinfo = _base64_text(parsed.username) or unquote(parsed.username)
        if ":" in decoded_userinfo:
            method, _password = decoded_userinfo.split(":", 1)
            password_present = True
    else:
        decoded = _base64_text(parsed.netloc.split("@", 1)[0])
        if decoded and "@" in decoded:
            userinfo, endpoint = decoded.rsplit("@", 1)
            if ":" in endpoint:
                host, raw_port = endpoint.rsplit(":", 1)
                port = _int_or_none(raw_port)
            if ":" in userinfo:
                method, _password = userinfo.split(":", 1)
                password_present = True
    provenance = Provenance(source="share-link", source_pointer=pointer, parser="ss-link")
    return ParsedConfiguration(
        parser_name="ss-link",
        source_pointer=pointer,
        source_faithful={"scheme": "ss", "host": host, "port": port, "fragment": display_name},
        connection=ConnectionSettings(
            protocol="shadowsocks",
            address=host,
            port=port,
            password_present=password_present,
            encryption=method,
            source_display_name=display_name,
        ),
        stream_settings=StreamSettings(
            network=_record("tcp", provenance),
            security=_record("none", provenance),
            source_faithful={"type": "tcp", "security": "none"},
        ),
        mux=MuxSettings(present=False),
    )


def _record(value: Any, provenance: Provenance) -> EvidenceRecord:
    state = FieldState.NULL if value is None else FieldState.VALUE
    return EvidenceRecord(
        value=value, evidence_type=EvidenceType.OBSERVED, provenance=provenance, state=state
    )


def _query_dict(query_string: str) -> dict[str, str]:
    return {
        key: values[-1] if values else ""
        for key, values in parse_qs(query_string, keep_blank_values=True).items()
    }


def _share_source(parsed: Any, query: dict[str, str], display_name: str | None) -> dict[str, Any]:
    return {
        "scheme": parsed.scheme,
        "host": parsed.hostname,
        "port": parsed.port,
        "query": _sanitize_mapping(query, sensitive={"pbk", "sid"}),
        "fragment": display_name,
    }


def _stream_source(query: dict[str, str]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key in [
        "type",
        "security",
        "sni",
        "fp",
        "pbk",
        "sid",
        "spx",
        "host",
        "path",
        "mode",
        "serviceName",
        "authority",
        "extra",
    ]:
        if key in query:
            result[key] = "[REDACTED]" if key in {"pbk", "sid"} else query[key]
    return result


def _reality_settings(query: dict[str, str]) -> dict[str, Any]:
    mapping = {
        "serverName": query.get("sni"),
        "fingerprint": query.get("fp"),
        "publicKey": "[REDACTED]" if query.get("pbk") else None,
        "publicKeyPresent": bool(query.get("pbk")),
        "shortId": "[REDACTED]" if query.get("sid") else None,
        "shortIdPresent": bool(query.get("sid")),
        "spiderX": query.get("spx"),
    }
    return {key: value for key, value in mapping.items() if value is not None}


def _tls_settings(query: dict[str, str]) -> dict[str, Any]:
    mapping = {
        "serverName": query.get("sni"),
        "allowInsecure": _bool_or_none(query.get("allowInsecure")),
        "fingerprint": query.get("fp"),
    }
    return {key: value for key, value in mapping.items() if value is not None}


def _tcp_settings(query: dict[str, str]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    if "headerType" in query:
        result["header"] = {"type": query["headerType"]}
    return result


def _grpc_settings(query: dict[str, str]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    if "serviceName" in query:
        result["serviceName"] = query["serviceName"]
    if "authority" in query:
        result["authority"] = query["authority"]
    return result


def _xhttp_settings(query: dict[str, str]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key in ["host", "path", "mode"]:
        if key in query:
            result[key] = query[key]
    if "extra" in query:
        result["extra"] = {"original": query["extra"]}
        try:
            decoded = json.loads(query["extra"])
        except json.JSONDecodeError:
            decoded = None
        if decoded is not None:
            result["extra"]["decoded"] = decoded
    return result


def _ws_settings(query: dict[str, str]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key in ["host", "path"]:
        if key in query:
            result[key] = query[key]
    return result


def _unknown_query_fields(query: dict[str, str], pointer: str) -> list[UnknownField]:
    return [
        UnknownField(
            key=key,
            value=value,
            source_path=f"{pointer}/query/{key}",
            parent_path=f"{pointer}/query",
            parser_context="vless-link",
        )
        for key, value in query.items()
        if key not in VLESS_KNOWN_QUERY_KEYS
    ]


def _base64_text(value: str) -> str | None:
    compact = "".join(value.split())
    if not compact:
        return None
    try:
        decoded = base64.urlsafe_b64decode(compact + "=" * ((4 - len(compact) % 4) % 4))
    except (binascii.Error, ValueError):
        return None
    try:
        return decoded.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _sanitize_mapping(value: dict[str, Any], *, sensitive: set[str]) -> dict[str, Any]:
    return {key: ("[REDACTED]" if key in sensitive else item) for key, item in value.items()}


def _int_or_none(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _string_or_none(value: Any) -> str | None:
    return value if isinstance(value, str) else None


def _bool_or_none(value: str | None) -> bool | None:
    if value is None:
        return None
    if value.lower() in {"1", "true", "yes"}:
        return True
    if value.lower() in {"0", "false", "no"}:
        return False
    return None
