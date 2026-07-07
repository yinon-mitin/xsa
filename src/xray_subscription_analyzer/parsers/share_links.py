"""Share-link splitting and VLESS parsing."""

from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any
from urllib.parse import parse_qs, parse_qsl, unquote, urlsplit

from pydantic import SecretStr

from xray_subscription_analyzer.models import (
    ConnectionSettings,
    EvidenceRecord,
    EvidenceType,
    FieldState,
    Hysteria2BandwidthSettings,
    Hysteria2BandwidthValue,
    Hysteria2CongestionSettings,
    Hysteria2ObfuscationSettings,
    Hysteria2PortSet,
    Hysteria2QuicSettings,
    Hysteria2Settings,
    Hysteria2TlsSettings,
    Hysteria2TransportSettings,
    MuxSettings,
    ParsedConfiguration,
    PortRange,
    Provenance,
    StreamSettings,
    UnknownField,
)

LINK_RE = re.compile(
    r"(?P<link>\b(?:vless|vmess|trojan|ss|socks|hysteria2|hy2|"
    r"hysteria2\+realm|hysteria2\+realm\+http)://[^\s]+)",
    re.IGNORECASE,
)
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
HYSTERIA2_SCHEMES = {"hysteria2", "hy2", "hysteria2+realm", "hysteria2+realm+http"}
HYSTERIA2_KNOWN_QUERY_KEYS = {
    "auth",
    "obfs",
    "obfs-password",
    "sni",
    "insecure",
    "pinSHA256",
    "ca",
    "clientCertificate",
    "clientKey",
    "minPacketSize",
    "maxPacketSize",
    "fastOpen",
    "lazy",
    "hopInterval",
    "minHopInterval",
    "maxHopInterval",
    "transport",
    "transport.type",
    "up",
    "down",
    "bandwidth.up",
    "bandwidth.down",
    "congestion",
    "congestion.type",
    "bbr.profile",
    "realm",
    "token",
    "rendezvous",
    "rendezvousHost",
    "rendezvousPort",
    "lport",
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
        elif scheme in HYSTERIA2_SCHEMES:
            configurations.append(parse_hysteria2_link(link, index=index))
    return configurations


def parse_hysteria2_link(link: str, *, index: int = 0) -> ParsedConfiguration:
    """Parse one Hysteria 2 URI without mapping it to Xray transport settings."""

    parsed = urlsplit(link)
    pointer = f"/links/{index}"
    query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    query = _query_from_pairs(query_pairs)
    display_name = unquote(parsed.fragment) if parsed.fragment else None
    userinfo, host, port_expression = _split_hysteria2_authority(parsed.netloc)
    if host is None:
        host = parsed.hostname
    port, multi_port, port_omitted = _hysteria2_port(port_expression)
    auth = unquote(userinfo) if userinfo else query.get("auth")
    source_query = _sanitize_mapping(query, sensitive={"auth", "obfs-password", "clientKey"})
    source_faithful = {
        "scheme": parsed.scheme,
        "host": host,
        "port": port_expression,
        "effective_port": port,
        "port_omitted": port_omitted,
        "query": source_query,
        "query_pairs": _sanitize_query_pairs(
            query_pairs, sensitive={"auth", "obfs-password", "clientKey"}
        ),
        "fragment": display_name,
    }
    if parsed.scheme.lower().startswith("hysteria2+realm"):
        source_faithful["realm_mode"] = True
    settings = Hysteria2Settings(
        server=host or "",
        host=host,
        port=port,
        port_omitted=port_omitted,
        multi_port=multi_port,
        port_set=_parse_port_set(multi_port or str(port) if port is not None else ""),
        auth=SecretStr(auth) if auth else None,
        auth_type="userinfo" if userinfo else ("query" if query.get("auth") else None),
        tls=_hysteria2_tls(query),
        obfuscation=_hysteria2_obfuscation(query),
        transport=_hysteria2_transport(query),
        quic=None,
        congestion=_hysteria2_congestion(query),
        bandwidth=_hysteria2_bandwidth(query),
        fast_open=_bool_or_none(query.get("fastOpen")),
        lazy=_bool_or_none(query.get("lazy")),
        realm=_hysteria2_realm(parsed.scheme.lower(), query),
        source_faithful=source_faithful,
        unknown_fields=_unknown_hysteria2_query(query_pairs),
    )
    return ParsedConfiguration(
        parser_name="hysteria2-link",
        source_pointer=pointer,
        source_faithful=source_faithful,
        connection=ConnectionSettings(
            protocol="hysteria2",
            address=host,
            port=port,
            password_present=bool(auth),
            source_display_name=display_name,
        ),
        stream_settings=None,
        mux=None,
        hysteria2=settings,
        unknown_fields=_unknown_query_fields_for_keys(
            query, pointer, HYSTERIA2_KNOWN_QUERY_KEYS, "hysteria2-link"
        ),
    )


def parse_hysteria2_client_config(
    document: dict[str, Any],
    *,
    pointer: str = "/",
) -> ParsedConfiguration | None:
    """Parse a local Hysteria 2 YAML/JSON client configuration."""

    if not _looks_like_hysteria2_config(document):
        return None
    server_value = document.get("server")
    if not isinstance(server_value, str) or not server_value.strip():
        return None
    host, port_expression = _split_server_value(server_value)
    port, multi_port, port_omitted = _hysteria2_port(port_expression)
    auth = document.get("auth")
    display_name = document.get("name") if isinstance(document.get("name"), str) else None
    tls_document = _dict_value(document.get("tls"))
    obfs_document = _dict_value(document.get("obfs"))
    quic_document = _dict_value(document.get("quic"))
    transport_document = _dict_value(document.get("transport"))
    congestion_document = _dict_value(document.get("congestion"))
    bandwidth_document = _dict_value(document.get("bandwidth"))
    resolver = document.get("resolver") if isinstance(document.get("resolver"), dict) else None
    local_modes = {
        key: document[key]
        for key in [
            "socks5",
            "http",
            "tcpForwarding",
            "udpForwarding",
            "tcpTProxy",
            "udpTProxy",
            "tcpRedirect",
            "tun",
        ]
        if key in document
    }
    settings = Hysteria2Settings(
        server=server_value,
        host=host,
        port=port,
        port_omitted=port_omitted,
        multi_port=multi_port,
        port_set=_parse_port_set(multi_port or str(port) if port is not None else ""),
        auth=SecretStr(str(auth)) if auth is not None else None,
        auth_type="config" if auth is not None else None,
        tls=_hysteria2_tls_from_config(tls_document),
        obfuscation=_hysteria2_obfuscation_from_config(obfs_document),
        transport=_hysteria2_transport_from_config(transport_document),
        quic=_hysteria2_quic_from_config(quic_document),
        congestion=_hysteria2_congestion_from_config(congestion_document),
        bandwidth=_hysteria2_bandwidth_from_config(bandwidth_document),
        fast_open=document.get("fastOpen") if isinstance(document.get("fastOpen"), bool) else None,
        lazy=document.get("lazy") if isinstance(document.get("lazy"), bool) else None,
        resolver=resolver,
        local_modes=_sanitize_mapping(local_modes, sensitive={"password", "clientKey", "auth"}),
        source_faithful=sanitize_hysteria2_config(document),
        unknown_fields={
            key: value
            for key, value in document.items()
            if key
            not in {
                "server",
                "realm",
                "auth",
                "tls",
                "transport",
                "obfs",
                "quic",
                "congestion",
                "bandwidth",
                "fastOpen",
                "lazy",
                "resolver",
                "socks5",
                "http",
                "tcpForwarding",
                "udpForwarding",
                "tcpTProxy",
                "udpTProxy",
                "tcpRedirect",
                "tun",
                "name",
            }
        },
    )
    return ParsedConfiguration(
        parser_name="hysteria2-config",
        source_pointer=pointer,
        source_faithful=sanitize_hysteria2_config(document),
        connection=ConnectionSettings(
            protocol="hysteria2",
            address=host,
            port=port,
            password_present=auth is not None,
            source_display_name=display_name,
        ),
        hysteria2=settings,
        unknown_fields=[
            UnknownField(
                key=key,
                value=value,
                source_path=f"{pointer.rstrip('/')}/{key}",
                parent_path=pointer,
                parser_context="hysteria2-config",
            )
            for key, value in settings.unknown_fields.items()
        ],
    )


def sanitize_hysteria2_config(document: dict[str, Any]) -> dict[str, Any]:
    """Return a report-safe Hysteria 2 config while preserving shape."""

    return _sanitize_mapping(
        document,
        sensitive={
            "auth",
            "password",
            "obfs-password",
            "pinSHA256",
            "clientKey",
            "client_key",
            "token",
        },
    )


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
    return _unknown_query_fields_for_keys(query, pointer, VLESS_KNOWN_QUERY_KEYS, "vless-link")


def _unknown_query_fields_for_keys(
    query: dict[str, str],
    pointer: str,
    known_keys: set[str],
    parser_context: str,
) -> list[UnknownField]:
    return [
        UnknownField(
            key=key,
            value=value,
            source_path=f"{pointer}/query/{key}",
            parent_path=f"{pointer}/query",
            parser_context=parser_context,
        )
        for key, value in query.items()
        if key not in known_keys
    ]


def _query_from_pairs(pairs: list[tuple[str, str]]) -> dict[str, str]:
    query: dict[str, str] = {}
    for key, value in pairs:
        query[key] = value
    return query


def _sanitize_query_pairs(
    pairs: list[tuple[str, str]],
    *,
    sensitive: set[str],
) -> list[tuple[str, str]]:
    return [(key, "[REDACTED]" if key in sensitive else value) for key, value in pairs]


def _split_hysteria2_authority(netloc: str) -> tuple[str | None, str | None, str | None]:
    hostport = netloc
    userinfo: str | None = None
    if "@" in hostport:
        raw_userinfo, hostport = hostport.rsplit("@", 1)
        userinfo = raw_userinfo or None
    if hostport.startswith("["):
        closing = hostport.find("]")
        if closing == -1:
            return userinfo, None, None
        host = hostport[1:closing]
        remainder = hostport[closing + 1 :]
        return userinfo, host, remainder[1:] if remainder.startswith(":") else None
    if ":" not in hostport:
        return userinfo, hostport or None, None
    host, port_expression = hostport.rsplit(":", 1)
    return userinfo, host or None, port_expression or None


def _hysteria2_port(port_expression: str | None) -> tuple[int | None, str | None, bool]:
    if port_expression is None:
        return 443, None, True
    if "," in port_expression or "-" in port_expression:
        first = port_expression.split(",", 1)[0].split("-", 1)[0]
        return _int_or_none(first), port_expression, False
    return _int_or_none(port_expression), None, False


def _parse_port_set(value: str) -> Hysteria2PortSet | None:
    if not value:
        return None
    ranges: list[PortRange] = []
    unique = 0
    for part in value.split(","):
        stripped = part.strip()
        if not stripped:
            continue
        if "-" in stripped:
            start_raw, end_raw = stripped.split("-", 1)
            start = _int_or_none(start_raw)
            end = _int_or_none(end_raw)
        else:
            start = end = _int_or_none(stripped)
        if start is None or end is None:
            continue
        ranges.append(PortRange(start=start, end=end))
        if 1 <= start <= end <= 65535:
            unique += end - start + 1
    return Hysteria2PortSet(original=value, ranges=ranges, unique_port_count=unique or None)


def _hysteria2_tls(query: dict[str, str]) -> Hysteria2TlsSettings | None:
    keys = {"sni", "insecure", "pinSHA256", "ca", "clientCertificate", "clientKey"}
    if not keys.intersection(query):
        return None
    source = _sanitize_mapping(
        {key: query[key] for key in keys if key in query},
        sensitive={"pinSHA256", "clientKey"},
    )
    return Hysteria2TlsSettings(
        sni=query.get("sni"),
        insecure=_bool_or_none(query.get("insecure")),
        pin_sha256=SecretStr(query["pinSHA256"]) if query.get("pinSHA256") else None,
        pin_sha256_present=bool(query.get("pinSHA256")),
        ca_present=bool(query.get("ca")),
        client_certificate_present=bool(query.get("clientCertificate")),
        client_key=SecretStr(query["clientKey"]) if query.get("clientKey") else None,
        client_key_present=bool(query.get("clientKey")),
        source_faithful=source,
    )


def _hysteria2_obfuscation(query: dict[str, str]) -> Hysteria2ObfuscationSettings | None:
    keys = {"obfs", "obfs-password", "minPacketSize", "maxPacketSize"}
    if not keys.intersection(query):
        return None
    source = _sanitize_mapping(
        {key: query[key] for key in keys if key in query},
        sensitive={"obfs-password"},
    )
    return Hysteria2ObfuscationSettings(
        type=query.get("obfs"),
        password=SecretStr(query["obfs-password"]) if query.get("obfs-password") else None,
        password_present=bool(query.get("obfs-password")),
        min_packet_size=_int_or_none(query.get("minPacketSize")),
        max_packet_size=_int_or_none(query.get("maxPacketSize")),
        source_faithful=source,
    )


def _hysteria2_transport(query: dict[str, str]) -> Hysteria2TransportSettings | None:
    keys = {"transport", "transport.type", "hopInterval", "minHopInterval", "maxHopInterval"}
    if not keys.intersection(query):
        return None
    source = {key: query[key] for key in keys if key in query}
    return Hysteria2TransportSettings(
        type=query.get("transport.type") or query.get("transport"),
        hop_interval=query.get("hopInterval"),
        min_hop_interval=query.get("minHopInterval"),
        max_hop_interval=query.get("maxHopInterval"),
        source_faithful=source,
    )


def _hysteria2_congestion(query: dict[str, str]) -> Hysteria2CongestionSettings | None:
    keys = {"congestion", "congestion.type", "bbr.profile"}
    if not keys.intersection(query):
        return None
    source = {key: query[key] for key in keys if key in query}
    return Hysteria2CongestionSettings(
        type=query.get("congestion.type") or query.get("congestion"),
        bbr_profile=query.get("bbr.profile"),
        source_faithful=source,
    )


def _hysteria2_bandwidth(query: dict[str, str]) -> Hysteria2BandwidthSettings | None:
    up = query.get("bandwidth.up") or query.get("up")
    down = query.get("bandwidth.down") or query.get("down")
    if up is None and down is None:
        return None
    source = {
        key: query[key] for key in {"bandwidth.up", "bandwidth.down", "up", "down"} if key in query
    }
    return Hysteria2BandwidthSettings(
        up=_bandwidth_value(up),
        down=_bandwidth_value(down),
        source_faithful=source,
    )


def _bandwidth_value(value: str | None) -> Hysteria2BandwidthValue | None:
    if value is None:
        return None
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([kmgt]?)(?:b(?:ps)?)?\s*", value, re.I)
    normalized: int | None = None
    if match:
        number = float(match.group(1))
        scale = {"": 1, "k": 1_000, "m": 1_000_000, "g": 1_000_000_000, "t": 1_000_000_000_000}[
            match.group(2).lower()
        ]
        normalized = int(number * scale)
    return Hysteria2BandwidthValue(original=value, bits_per_second=normalized)


def _hysteria2_realm(scheme: str, query: dict[str, str]) -> dict[str, Any] | None:
    if not scheme.startswith("hysteria2+realm"):
        return None
    return _sanitize_mapping(
        {
            "scheme": scheme,
            "realm": query.get("realm"),
            "token": query.get("token"),
            "rendezvous": query.get("rendezvous"),
            "rendezvousHost": query.get("rendezvousHost"),
            "rendezvousPort": query.get("rendezvousPort"),
            "lport": query.get("lport"),
        },
        sensitive={"token"},
    )


def _unknown_hysteria2_query(pairs: list[tuple[str, str]]) -> dict[str, Any]:
    unknown: dict[str, Any] = {}
    seen: dict[str, int] = {}
    for key, value in pairs:
        seen[key] = seen.get(key, 0) + 1
        if key not in HYSTERIA2_KNOWN_QUERY_KEYS:
            unknown.setdefault("query", []).append({"key": key, "value": value})
    duplicates = [key for key, count in seen.items() if count > 1]
    if duplicates:
        unknown["duplicate_query_parameters"] = duplicates
    return unknown


def _looks_like_hysteria2_config(document: dict[str, Any]) -> bool:
    if "server" not in document:
        return False
    return any(
        key in document
        for key in {
            "auth",
            "tls",
            "obfs",
            "quic",
            "congestion",
            "bandwidth",
            "fastOpen",
            "lazy",
            "socks5",
            "http",
            "tun",
        }
    )


def _dict_value(value: Any) -> dict[str, Any]:
    return {str(key): item for key, item in value.items()} if isinstance(value, dict) else {}


def _split_server_value(value: str) -> tuple[str | None, str | None]:
    userless = value.rsplit("@", 1)[-1]
    if userless.startswith("["):
        closing = userless.find("]")
        if closing == -1:
            return None, None
        host = userless[1:closing]
        remainder = userless[closing + 1 :]
        return host, remainder[1:] if remainder.startswith(":") else None
    if ":" not in userless:
        return userless, None
    host, port_expression = userless.rsplit(":", 1)
    return host or None, port_expression or None


def _hysteria2_tls_from_config(document: dict[str, Any]) -> Hysteria2TlsSettings | None:
    if not document:
        return None
    return Hysteria2TlsSettings(
        sni=_string_or_none(document.get("sni")),
        insecure=document.get("insecure") if isinstance(document.get("insecure"), bool) else None,
        pin_sha256=SecretStr(str(document["pinSHA256"]))
        if document.get("pinSHA256") is not None
        else None,
        pin_sha256_present=bool(document.get("pinSHA256")),
        ca_present=bool(document.get("ca")),
        client_certificate_present=bool(document.get("clientCertificate")),
        client_key=SecretStr(str(document["clientKey"]))
        if document.get("clientKey") is not None
        else None,
        client_key_present=bool(document.get("clientKey")),
        source_faithful=_sanitize_mapping(
            document, sensitive={"pinSHA256", "clientKey", "client_key"}
        ),
        unknown_fields={
            key: value
            for key, value in document.items()
            if key not in {"sni", "insecure", "pinSHA256", "ca", "clientCertificate", "clientKey"}
        },
    )


def _hysteria2_obfuscation_from_config(
    document: dict[str, Any],
) -> Hysteria2ObfuscationSettings | None:
    if not document:
        return None
    obfs_type = _string_or_none(document.get("type"))
    selector = _dict_value(document.get(obfs_type)) if obfs_type else {}
    password = document.get("password", selector.get("password"))
    return Hysteria2ObfuscationSettings(
        type=obfs_type,
        password=SecretStr(str(password)) if password is not None else None,
        password_present=password is not None,
        min_packet_size=_int_or_none(document.get("minPacketSize", selector.get("minPacketSize"))),
        max_packet_size=_int_or_none(document.get("maxPacketSize", selector.get("maxPacketSize"))),
        source_faithful=_sanitize_mapping(document, sensitive={"password"}),
        unknown_fields={
            key: value
            for key, value in document.items()
            if key not in {"type", "password", "minPacketSize", "maxPacketSize", obfs_type}
        },
    )


def _hysteria2_transport_from_config(
    document: dict[str, Any],
) -> Hysteria2TransportSettings | None:
    if not document:
        return None
    udp = _dict_value(document.get("udp"))
    return Hysteria2TransportSettings(
        type=_string_or_none(document.get("type")),
        hop_interval=_string_or_none(udp.get("hopInterval")),
        min_hop_interval=_string_or_none(udp.get("minHopInterval")),
        max_hop_interval=_string_or_none(udp.get("maxHopInterval")),
        source_faithful=document,
        unknown_fields={
            key: value for key, value in document.items() if key not in {"type", "udp"}
        },
    )


def _hysteria2_quic_from_config(document: dict[str, Any]) -> Hysteria2QuicSettings | None:
    if not document:
        return None
    return Hysteria2QuicSettings(
        init_stream_receive_window=_int_or_none(document.get("initStreamReceiveWindow")),
        max_stream_receive_window=_int_or_none(document.get("maxStreamReceiveWindow")),
        init_conn_receive_window=_int_or_none(document.get("initConnReceiveWindow")),
        max_conn_receive_window=_int_or_none(document.get("maxConnReceiveWindow")),
        max_idle_timeout=_string_or_none(document.get("maxIdleTimeout")),
        keep_alive_period=_string_or_none(document.get("keepAlivePeriod")),
        disable_path_mtu_discovery=document.get("disablePathMTUDiscovery")
        if isinstance(document.get("disablePathMTUDiscovery"), bool)
        else None,
        sockopts=document.get("sockopts") if isinstance(document.get("sockopts"), dict) else None,
        source_faithful=document,
        unknown_fields={
            key: value
            for key, value in document.items()
            if key
            not in {
                "initStreamReceiveWindow",
                "maxStreamReceiveWindow",
                "initConnReceiveWindow",
                "maxConnReceiveWindow",
                "maxIdleTimeout",
                "keepAlivePeriod",
                "disablePathMTUDiscovery",
                "sockopts",
            }
        },
    )


def _hysteria2_congestion_from_config(
    document: dict[str, Any],
) -> Hysteria2CongestionSettings | None:
    if not document:
        return None
    bbr = _dict_value(document.get("bbr"))
    return Hysteria2CongestionSettings(
        type=_string_or_none(document.get("type")),
        bbr_profile=_string_or_none(document.get("bbrProfile"))
        or _string_or_none(bbr.get("profile")),
        source_faithful=document,
        unknown_fields={
            key: value
            for key, value in document.items()
            if key not in {"type", "bbr", "bbrProfile"}
        },
    )


def _hysteria2_bandwidth_from_config(
    document: dict[str, Any],
) -> Hysteria2BandwidthSettings | None:
    if not document:
        return None
    up = _string_or_none(document.get("up"))
    down = _string_or_none(document.get("down"))
    return Hysteria2BandwidthSettings(
        up=_bandwidth_value(up),
        down=_bandwidth_value(down),
        source_faithful=document,
        unknown_fields={key: value for key, value in document.items() if key not in {"up", "down"}},
    )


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
    result: dict[str, Any] = {}
    for key, item in value.items():
        key_string = str(key)
        if key_string in sensitive:
            result[key_string] = "[REDACTED]"
        elif isinstance(item, dict):
            result[key_string] = _sanitize_mapping(item, sensitive=sensitive)
        elif isinstance(item, list):
            result[key_string] = [
                _sanitize_mapping(element, sensitive=sensitive)
                if isinstance(element, dict)
                else element
                for element in item
            ]
        else:
            result[key_string] = item
    return result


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
