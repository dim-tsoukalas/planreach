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

    # 2. Sensitive port exposure to 0.0.0.0/0 or ::/0
    for addr, sg in sorted(after.security_groups.items()):
        for rule in sg.rules:
            if rule.direction != "ingress":
                continue
            all_cidrs = [*rule.cidr_blocks, *rule.ipv6_cidr_blocks]
            if not all_cidrs:
                continue
            ips = IPSet.from_cidrs(all_cidrs)
            if not ips.contains_internet():
                continue
            proto = normalize_protocol(rule.protocol)
            if proto not in ("tcp", "all"):
                continue
            ports = PortSet.from_range(rule.from_port, rule.to_port, proto)
            exposed = [
                f"{port}/{svc}"
                for port, svc in SENSITIVE_PORTS.items()
                if ports.intervals.contains(port)
            ]
            if exposed:
                findings.append(
                    Finding(
                        code="SG_SENSITIVE_PUBLIC_EXPOSURE",
                        severity=Severity.CRITICAL,
                        title=f"Public internet exposure of sensitive port(s) on {addr}",
                        detail=(
                            f"Rule `{rule.source_address}` exposes `{', '.join(exposed)}` on `{addr}` "
                            f"directly to the public internet (`{ips.format(limit=2)}`)."
                        ),
                        resource=rule.source_address or addr,
                        remediation="Restrict ingress to specific private CIDRs, VPN/bastion CIDR, or a referenced Security Group.",
                        metadata={"exposed_ports": exposed, "sg": addr},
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
                remediation="Pass additional plan JSON files via `--plan network.json --plan app.json` to resolve cross-state security groups.",
            )
        )

    return findings
