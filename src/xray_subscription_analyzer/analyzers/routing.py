"""Static routing-policy analysis."""

from __future__ import annotations

import ipaddress
from typing import Any

from xray_subscription_analyzer.correlation.fingerprints import canonical_json
from xray_subscription_analyzer.models import (
    AnalysisFinding,
    EvidenceType,
    ParsedConfiguration,
    RoutingPolicy,
    RoutingRule,
)


def analyze_routing(
    routing: RoutingPolicy | None,
    parsed: list[ParsedConfiguration],
) -> list[AnalysisFinding]:
    """Return static routing findings without claiming runtime behavior."""

    if routing is None:
        return []
    findings: list[AnalysisFinding] = []
    findings.extend(_duplicate_rules(routing.rules))
    findings.extend(_missing_targets(routing, parsed))
    findings.extend(_target_classification(routing.rules))
    findings.extend(_broad_before_specific(routing.rules))
    findings.extend(_overlapping_ip_rules(routing.rules))
    return findings


def _duplicate_rules(rules: list[RoutingRule]) -> list[AnalysisFinding]:
    seen: dict[bytes, int] = {}
    findings: list[AnalysisFinding] = []
    for rule in rules:
        key = canonical_json(_match_conditions(rule.source_faithful))
        if key in seen:
            findings.append(
                AnalysisFinding(
                    title="Duplicate routing rule",
                    severity="low",
                    evidence_type=EvidenceType.HEURISTIC,
                    description="Two routing rules have identical static match conditions.",
                    confidence=0.95,
                    source_pointer=f"/routing/rules/{rule.index}",
                    rule_indices=[seen[key], rule.index],
                    evidence=[str(_match_conditions(rule.source_faithful))],
                    recommendation="Review whether both rules are required.",
                )
            )
        else:
            seen[key] = rule.index
    return findings


def _missing_targets(
    routing: RoutingPolicy,
    parsed: list[ParsedConfiguration],
) -> list[AnalysisFinding]:
    outbound_tags = {
        item.source_faithful.get("tag")
        for item in parsed
        if isinstance(item.source_faithful.get("tag"), str)
    }
    balancer_tags = {balancer.tag for balancer in routing.balancers if balancer.tag}
    findings: list[AnalysisFinding] = []
    for rule in routing.rules:
        if rule.outbound_tag and rule.outbound_tag not in outbound_tags:
            findings.append(
                AnalysisFinding(
                    title="Missing outbound tag",
                    severity="medium",
                    evidence_type=EvidenceType.HEURISTIC,
                    description=(
                        "A routing rule references an outbound tag not present in outbounds."
                    ),
                    confidence=1.0,
                    source_pointer=f"/routing/rules/{rule.index}/outboundTag",
                    rule_indices=[rule.index],
                    evidence=[rule.outbound_tag],
                    recommendation="Add the outbound or correct the rule outboundTag.",
                )
            )
        if rule.balancer_tag and rule.balancer_tag not in balancer_tags:
            findings.append(
                AnalysisFinding(
                    title="Missing balancer tag",
                    severity="medium",
                    evidence_type=EvidenceType.HEURISTIC,
                    description=(
                        "A routing rule references a balancer tag not present in balancers."
                    ),
                    confidence=1.0,
                    source_pointer=f"/routing/rules/{rule.index}/balancerTag",
                    rule_indices=[rule.index],
                    evidence=[rule.balancer_tag],
                    recommendation="Add the balancer or correct the rule balancerTag.",
                )
            )
    return findings


def _target_classification(rules: list[RoutingRule]) -> list[AnalysisFinding]:
    findings: list[AnalysisFinding] = []
    for rule in rules:
        if rule.action not in {"direct", "block", "proxy", "balancer"}:
            continue
        findings.append(
            AnalysisFinding(
                title=f"Rule targets {rule.action}",
                severity="info",
                evidence_type=EvidenceType.HEURISTIC,
                description=f"Static routing rule target is classified as {rule.action}.",
                confidence=1.0,
                source_pointer=f"/routing/rules/{rule.index}",
                rule_indices=[rule.index],
                evidence=[rule.outbound_tag or rule.balancer_tag or ""],
                recommendation="Use this as static routing context, not runtime proof.",
            )
        )
    return findings


def _broad_before_specific(rules: list[RoutingRule]) -> list[AnalysisFinding]:
    findings: list[AnalysisFinding] = []
    broad_indices: list[int] = []
    for rule in rules:
        if _is_broad(rule.source_faithful):
            broad_indices.append(rule.index)
            continue
        if broad_indices:
            findings.append(
                AnalysisFinding(
                    title="Broad rule before specific rule",
                    severity="low",
                    evidence_type=EvidenceType.HEURISTIC,
                    description="A broad earlier rule may shadow a later more specific rule.",
                    confidence=0.6,
                    source_pointer=f"/routing/rules/{rule.index}",
                    rule_indices=[broad_indices[-1], rule.index],
                    evidence=[
                        str(rules[broad_indices[-1]].source_faithful),
                        str(rule.source_faithful),
                    ],
                    recommendation="Review rule order; Xray evaluates routing rules in order.",
                )
            )
    return findings


def _overlapping_ip_rules(rules: list[RoutingRule]) -> list[AnalysisFinding]:
    findings: list[AnalysisFinding] = []
    networks: list[tuple[int, ipaddress.IPv4Network | ipaddress.IPv6Network]] = []
    for rule in rules:
        raw_ips = rule.source_faithful.get("ip")
        values = raw_ips if isinstance(raw_ips, list) else []
        for value in values:
            try:
                network = ipaddress.ip_network(str(value), strict=False)
            except ValueError:
                continue
            for other_index, other in networks:
                if network.overlaps(other):
                    findings.append(
                        AnalysisFinding(
                            title="Overlapping IP routing rules",
                            severity="low",
                            evidence_type=EvidenceType.HEURISTIC,
                            description=(
                                "Two routing rules contain overlapping IP/CIDR match values."
                            ),
                            confidence=0.8,
                            source_pointer=f"/routing/rules/{rule.index}/ip",
                            rule_indices=[other_index, rule.index],
                            evidence=[str(other), str(network)],
                            recommendation="Review rule order and intended IP policy.",
                        )
                    )
            networks.append((rule.index, network))
    return findings


def _match_conditions(rule: dict[str, Any]) -> dict[str, Any]:
    return {
        key: rule.get(key)
        for key in [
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
        ]
        if key in rule
    }


def _is_broad(rule: dict[str, Any]) -> bool:
    domains = rule.get("domain")
    ips = rule.get("ip")
    return domains == ["*"] or ips == ["0.0.0.0/0"] or (not domains and not ips)
