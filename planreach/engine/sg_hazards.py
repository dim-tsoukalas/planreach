"""Security Group structural hazard and external reference analyzer."""

from __future__ import annotations

from planreach.models.flow import IPSet, PortSet, normalize_protocol
from planreach.models.network import NetworkSnapshot
from planreach.models.report import Finding, Severity

SENSITIVE_PORTS: dict[int, str] = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
}


def analyze_sg_hazards(before: NetworkSnapshot, after: NetworkSnapshot) -> list[Finding]:
    """Detect Terraform SG inline/standalone wipe conflicts, unresolved external SGs, and new public exposures."""
    findings: list[Finding] = []

    # 1. Inline vs. standalone rule conflict detector (famous Terraform silent rule-wipe hazard)
    for addr, sg in sorted(after.security_groups.items()):
        if sg.has_inline_ingress and sg.has_standalone_ingress:
            findings.append(
                Finding(
                    code="SG_INLINE_STANDALONE_CONFLICT",
                    severity=Severity.HIGH,
                    title=f"Inline + standalone ingress conflict on {addr}",
                    detail=(
                        f"Security Group `{addr}` mixes inline `ingress` blocks with standalone "
                        f"`aws_security_group_rule` / `aws_vpc_security_group_ingress_rule` resources. "
                        f"Terraform will cause perpetual diffs or silently wipe rules on apply."
                    ),
                    resource=addr,
                    remediation="Migrate all inline ingress blocks to standalone `aws_vpc_security_group_ingress_rule` resources.",
                )
            )
        if sg.has_inline_egress and sg.has_standalone_egress:
            findings.append(
                Finding(
                    code="SG_INLINE_STANDALONE_CONFLICT",
                    severity=Severity.HIGH,
                    title=f"Inline + standalone egress conflict on {addr}",
                    detail=(
                        f"Security Group `{addr}` mixes inline `egress` blocks with standalone "
                        f"`aws_security_group_rule` / `aws_vpc_security_group_egress_rule` resources. "
                        f"Terraform will cause perpetual diffs or silently wipe rules on apply."
                    ),
                    resource=addr,
                    remediation="Migrate all inline egress blocks to standalone `aws_vpc_security_group_egress_rule` resources.",
                )
            )

    # 2. Sensitive port exposure to public Internet (IPv4, IPv6, and equivalent split CIDRs like 0.0.0.0/1 + 128.0.0.0/1)
    for addr, sg in sorted(after.security_groups.items()):
        # Aggregate all ingress rules by sensitive port so split CIDRs across rules are caught
        port_ips: dict[int, IPSet] = {}
        port_sources: dict[int, list[str]] = {}
        for rule in sg.rules:
            if rule.direction != "ingress":
                continue
            all_cidrs = [*rule.cidr_blocks, *rule.ipv6_cidr_blocks]
            if not all_cidrs:
                continue
            ips = IPSet.from_cidrs(all_cidrs)
            proto = normalize_protocol(rule.protocol)
            if proto not in ("tcp", "all"):
                continue
            ports = PortSet.from_range(rule.from_port, rule.to_port, proto)
            for port in SENSITIVE_PORTS:
                if ports.intervals.contains(port):
                    port_ips[port] = port_ips[port].union(ips) if port in port_ips else ips
                    port_sources.setdefault(port, []).append(rule.source_address or addr)

        exposed_ports: list[str] = []
        exposed_ips = IPSet.empty()
        sources: set[str] = set()
        for port, union_ips in sorted(port_ips.items()):
            pub_overlap = union_ips.intersect(IPSet.public_internet())
            if not pub_overlap.is_empty():
                exposed_ports.append(f"{port}/{SENSITIVE_PORTS[port]}")
                exposed_ips = exposed_ips.union(union_ips)
                sources.update(port_sources.get(port, []))

        if exposed_ports:
            src_label = ", ".join(sorted(sources)[:3])
            findings.append(
                Finding(
                    code="SG_SENSITIVE_PUBLIC_EXPOSURE",
                    severity=Severity.CRITICAL,
                    title=f"Public internet exposure of sensitive port(s) on {addr}",
                    detail=(
                        f"Rule(s) `{src_label}` expose `{', '.join(exposed_ports)}` on `{addr}` "
                        f"to public internet CIDR(s) (`{exposed_ips.format(limit=3)}`)."
                    ),
                    resource=sorted(sources)[0] if sources else addr,
                    remediation="Restrict ingress to specific private CIDRs, VPN/bastion CIDR, or a referenced Security Group.",
                    metadata={"exposed_ports": exposed_ports, "sg": addr},
                )
            )

    # 3. Transparently surface unresolved external SG references (never silently skip like Trivy #11992)
    for ext_ref in sorted(after.external_sg_refs):
        findings.append(
            Finding(
                code="EXTERNAL_SG_REFERENCE",
                severity=Severity.INFO,
                title=f"External Security Group referenced outside this plan: {ext_ref}",
                detail=(
                    f"Rules in this plan reference `{ext_ref}`, which is not defined in the provided "
                    f"Terraform plan file(s). PlanReach preserved its rules as an external endpoint."
                ),
                resource=ext_ref,
                remediation="Pass additional plan JSON files via `planreach diff network.json app.json` to resolve cross-state security groups.",
            )
        )

    # 4. Surface Terraform plan-time `after_unknown` network attributes
    for addr, sg in sorted(after.security_groups.items()):
        if sg.unknown_fields:
            findings.append(
                Finding(
                    code="TERRAFORM_UNKNOWN_NETWORK_ATTRIBUTE",
                    severity=Severity.HIGH,
                    title=f"Plan-time unknown Security Group rules on {addr}",
                    detail=(
                        f"Terraform `after_unknown` indicates policy-relevant attributes on `{addr}` "
                        f"are not known until apply: `{', '.join(sorted(sg.unknown_fields))}`. "
                        f"Affected invariants fail closed as UNKNOWN."
                    ),
                    resource=addr,
                    remediation="Avoid computing security-critical CIDRs/rules dynamically at apply time, or re-verify after apply.",
                )
            )
    for addr, rt in sorted(after.route_tables.items()):
        if rt.unknown_fields:
            findings.append(
                Finding(
                    code="TERRAFORM_UNKNOWN_NETWORK_ATTRIBUTE",
                    severity=Severity.HIGH,
                    title=f"Plan-time unknown routes on {addr}",
                    detail=(
                        f"Terraform `after_unknown` indicates routes on `{addr}` are not known until apply: "
                        f"`{', '.join(sorted(rt.unknown_fields))}`. Affected subnet invariants fail closed as UNKNOWN."
                    ),
                    resource=addr,
                    remediation="Make route destinations and gateway targets statically resolvable in Terraform plans.",
                )
            )
    for addr, nacl in sorted(after.nacls.items()):
        if nacl.unknown_fields:
            findings.append(
                Finding(
                    code="TERRAFORM_UNKNOWN_NETWORK_ATTRIBUTE",
                    severity=Severity.HIGH,
                    title=f"Plan-time unknown NACL rules on {addr}",
                    detail=(
                        f"Terraform `after_unknown` indicates NACL rules on `{addr}` are not known until apply: "
                        f"`{', '.join(sorted(nacl.unknown_fields))}`."
                    ),
                    resource=addr,
                    remediation="Make NACL rule actions, CIDRs, and ports statically resolvable at plan time.",
                )
            )

    # 5. Surface standalone rules whose target resource ID could not be resolved at plan time
    for rule_addr, direction in sorted(after.unresolved_sg_rules):
        findings.append(
            Finding(
                code="TERRAFORM_UNRESOLVED_RULE_TARGET",
                severity=Severity.HIGH,
                title=f"Unresolved Security Group target on {rule_addr}",
                detail=(
                    f"Standalone Security Group rule `{rule_addr}` ({direction}) has no resolvable "
                    f"`security_group_id` at plan time. Affected invariants fail closed as UNKNOWN."
                ),
                resource=rule_addr,
                remediation="Reference the target Security Group directly or ensure its ID is statically resolvable in the plan.",
            )
        )
    for rule_addr in sorted(after.unresolved_nacl_rules):
        findings.append(
            Finding(
                code="TERRAFORM_UNRESOLVED_RULE_TARGET",
                severity=Severity.HIGH,
                title=f"Unresolved Network ACL target on {rule_addr}",
                detail=(
                    f"Standalone NACL rule `{rule_addr}` has no resolvable `network_acl_id` at plan time. "
                    f"NACL invariants fail closed as UNKNOWN."
                ),
                resource=rule_addr,
                remediation="Reference the target Network ACL directly or ensure its ID is statically resolvable in the plan.",
            )
        )
    for route_addr in sorted(after.unresolved_routes):
        findings.append(
            Finding(
                code="TERRAFORM_UNRESOLVED_RULE_TARGET",
                severity=Severity.HIGH,
                title=f"Unresolved Route Table target on {route_addr}",
                detail=(
                    f"Standalone route `{route_addr}` has no resolvable `route_table_id` at plan time. "
                    f"Subnet routing invariants fail closed as UNKNOWN."
                ),
                resource=route_addr,
                remediation="Reference the target Route Table directly or ensure its ID is statically resolvable in the plan.",
            )
        )
    for assoc_addr in sorted(after.unresolved_rt_associations):
        findings.append(
            Finding(
                code="TERRAFORM_UNRESOLVED_RULE_TARGET",
                severity=Severity.HIGH,
                title=f"Unresolved Route Table association on {assoc_addr}",
                detail=(
                    f"Route table association `{assoc_addr}` could not be resolved to a modeled "
                    f"Route Table and Subnet at plan time. Subnet routing checks fail closed as UNKNOWN."
                ),
                resource=assoc_addr,
                remediation="Ensure both the Route Table and Subnet are modeled in the provided plan file(s) and statically resolvable.",
            )
        )
    for assoc_addr in sorted(after.unresolved_nacl_associations):
        findings.append(
            Finding(
                code="TERRAFORM_UNRESOLVED_RULE_TARGET",
                severity=Severity.HIGH,
                title=f"Unresolved Network ACL association on {assoc_addr}",
                detail=(
                    f"Network ACL association `{assoc_addr}` could not be resolved to a modeled "
                    f"Network ACL and Subnet at plan time. Subnet NACL checks fail closed as UNKNOWN."
                ),
                resource=assoc_addr,
                remediation="Ensure both the Network ACL and Subnet are modeled in the provided plan file(s) and statically resolvable.",
            )
        )

    # 6. Surface unsupported AWS networking/policy resources explicitly instead of silently ignoring them
    for res_addr, rtype in sorted(after.unsupported_network_resources):
        findings.append(
            Finding(
                code="UNSUPPORTED_NETWORK_RESOURCE",
                severity=Severity.MEDIUM,
                title=f"Unsupported AWS networking resource `{rtype}` ({res_addr})",
                detail=(
                    f"Plan contains `{res_addr}` (`{rtype}`), which is not yet modeled by PlanReach. "
                    f"Checks routed through or governed by this resource fail closed as UNKNOWN where applicable."
                ),
                resource=res_addr,
                remediation="Review traffic paths affected by this resource manually or track support on GitHub Issues.",
                metadata={"resource_type": rtype},
            )
        )

    return findings
