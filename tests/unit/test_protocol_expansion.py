from __future__ import annotations

import base64
import json

from xray_subscription_analyzer.correlation.fingerprints import (
    connection_fingerprint,
    semantic_fingerprint,
    transport_fingerprint,
)
from xray_subscription_analyzer.normalizers.configurations import normalize_configurations
from xray_subscription_analyzer.parsers.share_links import parse_share_links
from xray_subscription_analyzer.parsers.xray_json import (
    extract_dns_policy,
    extract_routing_policy,
    parse_xray_document,
)


def test_vmess_trojan_and_shadowsocks_share_links() -> None:
    vmess_payload = {
        "v": "2",
        "ps": "Example VMess",
        "add": "vmess.example.com",
        "port": "443",
        "id": "11111111-1111-4111-8111-111111111111",
        "scy": "auto",
        "net": "ws",
        "type": "none",
        "host": "ws.example.com",
        "path": "/ws",
        "tls": "tls",
        "sni": "front.example.com",
    }
    vmess_encoded = base64.urlsafe_b64encode(json.dumps(vmess_payload).encode()).decode()
    text = "\n".join(
        [
            f"vmess://{vmess_encoded}",
            "trojan://secret@trojan.example.com:443?security=tls&sni=front.example.com#Trojan",
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@ss.example.com:8388#SS",
        ]
    )

    parsed = parse_share_links(text)
    normalized = normalize_configurations(parsed)

    assert [item.connection.protocol for item in normalized] == [
        "vmess",
        "trojan",
        "shadowsocks",
    ]
    assert normalized[0].connection.uuid_present is True
    assert normalized[1].connection.password_present is True
    assert normalized[2].connection.encryption == "aes-256-gcm"
    assert normalized[0].stream_settings is not None
    assert normalized[0].stream_settings.ws_settings == {"host": "ws.example.com", "path": "/ws"}


def test_xray_dns_routing_balancer_extraction_and_fingerprints() -> None:
    document = {
        "dns": {
            "servers": ["https://dns.example.com/dns-query", {"address": "1.1.1.1"}],
            "hosts": {"domain:example.org": "127.0.0.1"},
            "disableCache": False,
            "futureDns": [],
        },
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "domainMatcher": "hybrid",
            "rules": [
                {"type": "field", "domain": ["geosite:private"], "outboundTag": "direct"},
                {"type": "field", "ip": ["geoip:private"], "outboundTag": "block"},
                {"type": "field", "domain": ["example.com"], "balancerTag": "auto"},
            ],
            "balancers": [
                {
                    "tag": "auto",
                    "selector": ["proxy-a", "proxy-b"],
                    "strategy": {"type": "leastPing"},
                    "fallbackTag": "proxy-a",
                    "futureBalancer": {},
                }
            ],
        },
        "outbounds": [
            {
                "protocol": "vless",
                "tag": "proxy-a",
                "settings": {
                    "vnext": [
                        {
                            "address": "edge.example.com",
                            "port": 443,
                            "users": [{"id": "id", "encryption": "none"}],
                        }
                    ]
                },
                "streamSettings": {"network": "tcp", "security": "reality"},
            },
            {"protocol": "freedom", "tag": "direct"},
            {"protocol": "blackhole", "tag": "block"},
        ],
    }

    parsed, _unknowns = parse_xray_document(document)
    dns = extract_dns_policy(document)
    routing = extract_routing_policy(document)
    normalized = normalize_configurations(parsed)

    assert dns is not None
    assert dns.servers[0] == "https://dns.example.com/dns-query"
    assert dns.unknown_fields[0].key == "futureDns"
    assert routing is not None
    assert [rule.action for rule in routing.rules] == ["direct", "block", "balancer"]
    assert routing.balancers[0].selector == ["proxy-a", "proxy-b"]
    assert len(normalized) == 1
    assert connection_fingerprint(normalized[0]) != transport_fingerprint(normalized[0])
    assert len(semantic_fingerprint(normalized[0])) == 64
