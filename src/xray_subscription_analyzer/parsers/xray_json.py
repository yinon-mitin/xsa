"""Xray JSON parser with outbound classification."""

from __future__ import annotations

import json
from typing import Any, Literal

from xray_subscription_analyzer.models import (
    Balancer,
    ConnectionSettings,
    DnsPolicy,
    EvidenceRecord,
    EvidenceType,
    FieldState,
    MuxSettings,
    ParsedConfiguration,
    Provenance,
    RoutingPolicy,
    RoutingRule,
    StreamSettings,
    UnknownField,
)

PROXY_PROTOCOLS = {"vless", "vmess", "trojan", "shadowsocks", "socks", "http"}
Action = Literal["proxy", "direct", "block", "dns", "internal", "unsupported"]
KNOWN_OUTBOUND_KEYS = {
    "protocol",
    "tag",
    "sendThrough",
    "settings",
    "streamSettings",
    "proxySettings",
    "mux",
}
KNOWN_STREAM_KEYS = {
    "network",
    "security",
    "realitySettings",
    "tlsSettings",
    "sockopt",
    "tcpSettings",
    "grpcSettings",
    "xhttpSettings",
    "wsSettings",
    "httpSettings",
    "httpupgradeSettings",
    "kcpSettings",
    "quicSettings",
    "dsSettings",
    "splithttpSettings",
}
KNOWN_MUX_KEYS = {"enabled", "concurrency", "xudpConcurrency", "xudpProxyUDP443"}
KNOWN_DNS_KEYS = {
    "servers",
    "hosts",
    "clientIp",
    "queryStrategy",
    "disableCache",
    "disableFallback",
    "disableFallbackIfMatch",
    "tag",
    "FakeDNS",
    "finalQuery",
}
KNOWN_ROUTING_KEYS = {
    "domainStrategy",
    "domainMatcher",
    "rules",
    "balancers",
    "observatory",
    "burstObservatory",
}
KNOWN_RULE_KEYS = {
    "type",
    "domain",
    "ip",
    "port",
    "sourcePort",
    "network",
    "source",
    "user",
    "inboundTag",
    "protocol",
    "attrs",
    "outboundTag",
    "balancerTag",
}
KNOWN_BALANCER_KEYS = {"tag", "selector", "strategy", "fallbackTag"}


def parse_xray_document(document: Any) -> tuple[list[ParsedConfiguration], list[UnknownField]]:
    """Parse Xray JSON root or list of outbound-like objects."""

    if isinstance(document, list):
        outbounds = document
        root_unknowns: list[UnknownField] = []
    elif isinstance(document, dict):
        outbounds = document.get("outbounds", [])
        root_unknowns = [
            UnknownField(
                key=key,
                value=value,
                source_path=f"/{key}",
                parent_path="/",
                parser_context="xray-json",
            )
            for key, value in document.items()
            if key
            not in {
                "log",
                "api",
                "dns",
                "routing",
                "policy",
                "inbounds",
                "outbounds",
                "transport",
                "stats",
                "reverse",
                "fakedns",
                "observatory",
                "burstObservatory",
                "metrics",
                "browserForwarder",
                "remarks",
                "metadata",
            }
        ]
    else:
        return [], []
    parsed: list[ParsedConfiguration] = []
    for index, outbound in enumerate(outbounds):
        if isinstance(outbound, dict):
            parsed.append(_parse_outbound(outbound, index))
    return parsed, root_unknowns


def extract_dns_policy(document: Any) -> DnsPolicy | None:
    """Extract and preserve the root DNS policy."""

    if not isinstance(document, dict) or not isinstance(document.get("dns"), dict):
        return None
    dns = document["dns"]
    hosts = dns.get("hosts") if isinstance(dns.get("hosts"), dict) else {}
    servers = dns.get("servers") if isinstance(dns.get("servers"), list) else []
    return DnsPolicy(
        source_faithful=dns,
        servers=servers,
        hosts=hosts,
        unknown_fields=_unknown_fields(dns, KNOWN_DNS_KEYS, "/dns"),
    )


def extract_routing_policy(document: Any) -> RoutingPolicy | None:
    """Extract and preserve routing rules and balancers."""

    if not isinstance(document, dict) or not isinstance(document.get("routing"), dict):
        return None
    routing = document["routing"]
    rules: list[RoutingRule] = []
    raw_rules = routing.get("rules") if isinstance(routing.get("rules"), list) else []
    for index, rule in enumerate(raw_rules):
        if not isinstance(rule, dict):
            continue
        outbound_tag = rule.get("outboundTag")
        balancer_tag = rule.get("balancerTag")
        rules.append(
            RoutingRule(
                index=index,
                source_faithful=rule,
                outbound_tag=outbound_tag if isinstance(outbound_tag, str) else None,
                balancer_tag=balancer_tag if isinstance(balancer_tag, str) else None,
                action=_routing_action(outbound_tag, balancer_tag),
                unknown_fields=_unknown_fields(rule, KNOWN_RULE_KEYS, f"/routing/rules/{index}"),
            )
        )
    balancers = _balancers(routing.get("balancers"))
    return RoutingPolicy(
        source_faithful=routing,
        domain_strategy=routing.get("domainStrategy"),
        domain_matcher=routing.get("domainMatcher"),
        rules=rules,
        balancers=balancers,
        unknown_fields=_unknown_fields(routing, KNOWN_ROUTING_KEYS, "/routing"),
    )


def _parse_outbound(outbound: dict[str, Any], index: int) -> ParsedConfiguration:
    pointer = f"/outbounds/{index}"
    protocol = str(outbound.get("protocol", "unsupported"))
    action = _classify(protocol)
    connection = _connection(outbound, protocol) if action == "proxy" else None
    stream_value = outbound.get("streamSettings")
    stream = _stream(stream_value, pointer) if isinstance(stream_value, dict) else None
    return ParsedConfiguration(
        parser_name="xray-json",
        source_pointer=pointer,
        source_faithful=outbound,
        connection=connection,
        stream_settings=stream,
        mux=_mux(outbound.get("mux"), pointer),
        unknown_fields=_unknown_fields(outbound, KNOWN_OUTBOUND_KEYS, pointer),
        action=action,
    )


def _routing_action(outbound_tag: Any, balancer_tag: Any) -> str:
    if isinstance(balancer_tag, str) and balancer_tag:
        return "balancer"
    if outbound_tag == "direct":
        return "direct"
    if outbound_tag == "block":
        return "block"
    if outbound_tag == "dns-out":
        return "dns"
    if isinstance(outbound_tag, str) and outbound_tag:
        return "proxy"
    return "unknown"


def _balancers(value: Any) -> list[Balancer]:
    if not isinstance(value, list):
        return []
    result: list[Balancer] = []
    for index, item in enumerate(value):
        if not isinstance(item, dict):
            continue
        raw_selector = item.get("selector")
        selector: list[Any] = raw_selector if isinstance(raw_selector, list) else []
        tag = item.get("tag")
        fallback = item.get("fallbackTag")
        result.append(
            Balancer(
                tag=tag if isinstance(tag, str) else None,
                selector=[str(entry) for entry in selector],
                strategy=item.get("strategy"),
                fallback_tag=fallback if isinstance(fallback, str) else None,
                source_faithful=item,
                unknown_fields=_unknown_fields(
                    item,
                    KNOWN_BALANCER_KEYS,
                    f"/routing/balancers/{index}",
                ),
            )
        )
    return result


def _classify(protocol: str) -> Action:
    normalized = protocol.lower()
    if normalized in PROXY_PROTOCOLS:
        return "proxy"
    if normalized == "freedom":
        return "direct"
    if normalized == "blackhole":
        return "block"
    if normalized == "dns":
        return "dns"
    if normalized == "loopback":
        return "internal"
    return "unsupported"


def _connection(outbound: dict[str, Any], protocol: str) -> ConnectionSettings:
    settings = outbound.get("settings") if isinstance(outbound.get("settings"), dict) else {}
    address: str | None = None
    port: int | None = None
    uuid_present: bool | None = None
    password_present: bool | None = None
    encryption: str | None = None
    flow: str | None = None
    vnext = settings.get("vnext") if isinstance(settings, dict) else None
    servers = settings.get("servers") if isinstance(settings, dict) else None
    if isinstance(vnext, list) and vnext and isinstance(vnext[0], dict):
        first = vnext[0]
        address = first.get("address")
        port = first.get("port")
        users = first.get("users")
        if isinstance(users, list) and users and isinstance(users[0], dict):
            user = users[0]
            uuid_present = bool(user.get("id"))
            encryption = user.get("encryption")
            flow = user.get("flow")
    elif isinstance(servers, list) and servers and isinstance(servers[0], dict):
        first = servers[0]
        address = first.get("address")
        port = first.get("port")
        password_present = bool(first.get("password"))
    return ConnectionSettings(
        protocol=protocol,
        address=address,
        port=port,
        uuid_present=uuid_present,
        password_present=password_present,
        encryption=encryption,
        flow=flow,
        outbound_tag=outbound.get("tag"),
        source_display_name=outbound.get("tag"),
    )


def _stream(value: dict[str, Any], pointer: str) -> StreamSettings:
    provenance = Provenance(
        source="xray-json", source_pointer=f"{pointer}/streamSettings", parser="xray-json"
    )
    return StreamSettings(
        network=_record(value.get("network"), provenance) if "network" in value else None,
        security=_record(value.get("security"), provenance) if "security" in value else None,
        reality_settings=value.get("realitySettings"),
        tls_settings=value.get("tlsSettings"),
        sockopt=value.get("sockopt"),
        tcp_settings=value.get("tcpSettings"),
        grpc_settings=value.get("grpcSettings"),
        xhttp_settings=_xhttp_settings(value.get("xhttpSettings")),
        ws_settings=value.get("wsSettings"),
        network_specific={
            key: value[key]
            for key in [
                "httpSettings",
                "httpupgradeSettings",
                "kcpSettings",
                "quicSettings",
                "dsSettings",
                "splithttpSettings",
            ]
            if key in value
        },
        source_faithful=value,
        unknown_fields=_unknown_fields(value, KNOWN_STREAM_KEYS, f"{pointer}/streamSettings"),
    )


def _mux(value: Any, pointer: str) -> MuxSettings | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        return MuxSettings(present=True, source_faithful={"value": value})
    provenance = Provenance(source="xray-json", source_pointer=f"{pointer}/mux", parser="xray-json")
    return MuxSettings(
        present=True,
        enabled=_record(value.get("enabled"), provenance) if "enabled" in value else None,
        concurrency=_record(value.get("concurrency"), provenance)
        if "concurrency" in value
        else None,
        xudp_concurrency=_record(value.get("xudpConcurrency"), provenance)
        if "xudpConcurrency" in value
        else None,
        xudp_proxy_udp443=_record(value.get("xudpProxyUDP443"), provenance)
        if "xudpProxyUDP443" in value
        else None,
        source_faithful=value,
        unknown_fields=_unknown_fields(value, KNOWN_MUX_KEYS, f"{pointer}/mux"),
    )


def _xhttp_settings(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    result = dict(value)
    extra = result.get("extra")
    if isinstance(extra, str):
        result["extra"] = {"original": extra}
        decoded = _decode_nested_json(extra, depth=0, max_depth=3)
        if decoded is not None:
            result["extra"]["decoded"] = decoded
    return result


def _decode_nested_json(value: str, *, depth: int, max_depth: int) -> Any:
    if depth >= max_depth:
        return None
    try:
        decoded = json.loads(value)
    except json.JSONDecodeError:
        return None
    if isinstance(decoded, dict):
        return {
            key: _decode_nested_json(item, depth=depth + 1, max_depth=max_depth)
            if isinstance(item, str) and item.strip().startswith(("{", "["))
            else item
            for key, item in decoded.items()
        }
    if isinstance(decoded, list):
        return [
            _decode_nested_json(item, depth=depth + 1, max_depth=max_depth)
            if isinstance(item, str) and item.strip().startswith(("{", "["))
            else item
            for item in decoded
        ]
    return decoded


def _record(value: Any, provenance: Provenance) -> EvidenceRecord:
    state = FieldState.NULL if value is None else FieldState.VALUE
    return EvidenceRecord(
        value=value, evidence_type=EvidenceType.OBSERVED, provenance=provenance, state=state
    )


def _unknown_fields(
    value: dict[str, Any],
    known: set[str],
    pointer: str,
) -> list[UnknownField]:
    return [
        UnknownField(
            key=key,
            value=item,
            source_path=f"{pointer}/{key}",
            parent_path=pointer,
            parser_context="xray-json",
        )
        for key, item in value.items()
        if key not in known
    ]
