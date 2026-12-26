"""Security Group layer reachability evaluation (IPv4/IPv6 CIDR union and SG-to-SG edges)."""

from __future__ import annotations

from dataclasses import dataclass

from planreach.models.flow import FlowSpace, IPSet, PortSet
from planreach.models.network import NetworkSnapshot, SecurityGroup
from planreach.models.report import ReachabilityStatus

INTERNET_LABEL = "Internet (Public IPv4/IPv6)"


@dataclass
class PathCheckResult:
    status: ReachabilityStatus
    allowed_space: FlowSpace
    reason: str

    @property
    def reachable(self) -> bool:
        return self.status == ReachabilityStatus.REACHABLE


def _sg_display_name(sg: SecurityGroup) -> str:
    if sg.name and not sg.address.startswith("external:"):
        return f"sg:{sg.name} ({sg.address})"
    return sg.address


def _sg_cidr_flows(sg: SecurityGroup, direction: str) -> FlowSpace:
    """Exact union of all CIDR-based flows (IPv4 & IPv6) for an SG in a given direction."""
    space = FlowSpace.empty()
    for rule in sg.rules:
        if rule.direction != direction:
            continue
        cidrs = [*rule.cidr_blocks, *rule.ipv6_cidr_blocks]
        if not cidrs:
            continue
        ips = IPSet.from_cidrs(cidrs)
        ports = PortSet.from_range(rule.from_port, rule.to_port, rule.protocol)
        space = space.union(FlowSpace.from_rule(rule.protocol, ips, ports))
    return space


def _sg_public_internet_flows(sg: SecurityGroup) -> FlowSpace:
    """Exact FlowSpace of publicly routable IPv4/IPv6 traffic permitted by SG ingress rules.

    Computes the full interval union of ingress rules first, then intersects with
    IPSet.public_internet() so dual-stack (::/0), split equivalent CIDRs (0.0.0.0/1 + 128.0.0.0/1),
    and partial public CIDRs (e.g., 8.8.8.8/32) are all detected accurately.
    """
    ingress = _sg_cidr_flows(sg, "ingress")
    if ingress.is_empty():
        return FlowSpace.empty()
    pub_mask = FlowSpace.from_rule("all", IPSet.public_internet(), PortSet.all())
    return ingress.intersect(pub_mask)


@dataclass
class _SGToSGEval:
    definite_flows: FlowSpace
    uncertain_flows: FlowSpace
    uncertain_reason: str = ""


def _vpc_cidr_ipset(sg: SecurityGroup, snapshot: NetworkSnapshot | None) -> IPSet | None:
    """Return the IPSet of the SG's VPC CIDR(s) if modeled, else None."""
    if snapshot is None or not sg.vpc_ref:
        return None
    resolved_vpc = snapshot.resolve_ref(sg.vpc_ref)
    if not resolved_vpc or resolved_vpc not in snapshot.vpcs:
        return None
    vpc = snapshot.vpcs[resolved_vpc]
    cidrs = [c for c in (vpc.cidr_block, vpc.ipv6_cidr_block) if c]
    if not cidrs:
        return None
    return IPSet.from_cidrs(cidrs)


def _sg_to_sg_eval(
    src_sg: SecurityGroup,
    dst_sg: SecurityGroup,
    snapshot: NetworkSnapshot | None = None,
) -> _SGToSGEval:
    """Evaluate stateful SG-to-SG flows preserving IPv4/IPv6 families and restricted-CIDR uncertainty.

    - Definite matches: SG-ID references (`referenced_security_group_id`/`self`), full-family
      CIDR coverage (`0.0.0.0/0` or `::/0`, including split equivalents), or full peer VPC CIDR.
    - Restricted CIDRs (e.g., `192.0.2.1/32` or a sub-CIDR without workload IP bindings):
      - If the peer's VPC CIDR is modeled and disjoint, cannot reach the peer inside that VPC.
      - Otherwise recorded in `uncertain_flows` so queries return `UNKNOWN` instead of overconfidently
        claiming `REACHABLE`.
    """
    dst_vpc_ips = _vpc_cidr_ipset(dst_sg, snapshot)
    src_vpc_ips = _vpc_cidr_ipset(src_sg, snapshot)

    src_def = FlowSpace.empty()
    src_unc = FlowSpace.empty()
    restricted_notes: list[str] = []

    # 1. Explicit SG-ID / self egress rules (definite for both IPv4 & IPv6)
    for rule in src_sg.rules:
        if rule.direction != "egress":
            continue
        if (rule.referenced_sg_ref == dst_sg.address) or (
            rule.self_ref and src_sg.address == dst_sg.address
        ):
            ports = PortSet.from_range(rule.from_port, rule.to_port, rule.protocol)
            src_def = src_def.union(FlowSpace.from_rule(rule.protocol, IPSet.any_all(), ports))

    # 2. CIDR egress rules (evaluate exact union per protocol/port)
    src_cidr_egress = _sg_cidr_flows(src_sg, "egress")
    for rect in src_cidr_egress.rects:
        def_fam = IPSet.empty()
        unc_fam = IPSet.empty()

        # IPv4 coverage check
        if not rect.ips.ipv4.is_empty():
            v4_all = rect.ips.ipv4 == IPSet.any_ipv4().ipv4
            v4_covers_vpc = bool(
                dst_vpc_ips and not dst_vpc_ips.ipv4.is_empty() and dst_vpc_ips.ipv4.is_subset(rect.ips.ipv4)
            )
            if v4_all or v4_covers_vpc:
                def_fam = def_fam.union(IPSet.any_ipv4())
            elif dst_vpc_ips is None or not dst_vpc_ips.ipv4.intersect(rect.ips.ipv4).is_empty():
                unc_fam = unc_fam.union(IPSet.any_ipv4())
                restricted_notes.append(f"egress {rect.ips.format(limit=2)}")

        # IPv6 coverage check
        if not rect.ips.ipv6.is_empty():
            v6_all = rect.ips.ipv6 == IPSet.any_ipv6().ipv6
            v6_covers_vpc = bool(
                dst_vpc_ips and not dst_vpc_ips.ipv6.is_empty() and dst_vpc_ips.ipv6.is_subset(rect.ips.ipv6)
            )
            if v6_all or v6_covers_vpc:
                def_fam = def_fam.union(IPSet.any_ipv6())
            elif dst_vpc_ips is None or not dst_vpc_ips.ipv6.intersect(rect.ips.ipv6).is_empty():
                unc_fam = unc_fam.union(IPSet.any_ipv6())
                restricted_notes.append(f"egress {rect.ips.format(limit=2)}")

        if not def_fam.is_empty():
            src_def = src_def.union(FlowSpace.from_rule(rect.protocol, def_fam, rect.ports))
        if not unc_fam.is_empty():
            src_unc = src_unc.union(FlowSpace.from_rule(rect.protocol, unc_fam, rect.ports))

    if src_def.is_empty() and src_unc.is_empty():
        return _SGToSGEval(FlowSpace.empty(), FlowSpace.empty())

    dst_def = FlowSpace.empty()
    dst_unc = FlowSpace.empty()

    # 3. Explicit SG-ID / self ingress rules on dst_sg (definite for both IPv4 & IPv6)
    for rule in dst_sg.rules:
        if rule.direction != "ingress":
            continue
        if (rule.referenced_sg_ref == src_sg.address) or (
            rule.self_ref and src_sg.address == dst_sg.address
        ):
            ports = PortSet.from_range(rule.from_port, rule.to_port, rule.protocol)
            dst_def = dst_def.union(FlowSpace.from_rule(rule.protocol, IPSet.any_all(), ports))

    # 4. CIDR ingress rules on dst_sg (exact union per protocol/port)
    dst_cidr_ingress = _sg_cidr_flows(dst_sg, "ingress")
    for rect in dst_cidr_ingress.rects:
        def_fam = IPSet.empty()
        unc_fam = IPSet.empty()

        if not rect.ips.ipv4.is_empty():
            v4_all = rect.ips.ipv4 == IPSet.any_ipv4().ipv4
            v4_covers_vpc = bool(
                src_vpc_ips and not src_vpc_ips.ipv4.is_empty() and src_vpc_ips.ipv4.is_subset(rect.ips.ipv4)
            )
            if v4_all or v4_covers_vpc:
                def_fam = def_fam.union(IPSet.any_ipv4())
            elif src_vpc_ips is None or not src_vpc_ips.ipv4.intersect(rect.ips.ipv4).is_empty():
                unc_fam = unc_fam.union(IPSet.any_ipv4())
                restricted_notes.append(f"ingress {rect.ips.format(limit=2)}")

        if not rect.ips.ipv6.is_empty():
            v6_all = rect.ips.ipv6 == IPSet.any_ipv6().ipv6
            v6_covers_vpc = bool(
                src_vpc_ips and not src_vpc_ips.ipv6.is_empty() and src_vpc_ips.ipv6.is_subset(rect.ips.ipv6)
            )
            if v6_all or v6_covers_vpc:
                def_fam = def_fam.union(IPSet.any_ipv6())
            elif src_vpc_ips is None or not src_vpc_ips.ipv6.intersect(rect.ips.ipv6).is_empty():
                unc_fam = unc_fam.union(IPSet.any_ipv6())
                restricted_notes.append(f"ingress {rect.ips.format(limit=2)}")

        if not def_fam.is_empty():
            dst_def = dst_def.union(FlowSpace.from_rule(rect.protocol, def_fam, rect.ports))
        if not unc_fam.is_empty():
            dst_unc = dst_unc.union(FlowSpace.from_rule(rect.protocol, unc_fam, rect.ports))

    definite = src_def.intersect(dst_def)
    possible = src_def.union(src_unc).intersect(dst_def.union(dst_unc))
    uncertain = possible.subtract(definite)
    reason = ""
    if not uncertain.is_empty():
        uniq_notes = ", ".join(sorted(set(restricted_notes))[:3])
        reason = (
            f"Restricted CIDR rule(s) ({uniq_notes}) cannot be proven to match or exclude "
            f"peer Security Group ENIs without workload IP bindings."
        )
    return _SGToSGEval(definite_flows=definite, uncertain_flows=uncertain, uncertain_reason=reason)


def _sg_to_sg_flows(
    src_sg: SecurityGroup,
    dst_sg: SecurityGroup,
    snapshot: NetworkSnapshot | None = None,
) -> FlowSpace:
    """Return definite stateful SG-to-SG FlowSpace for connectivity graph diffing."""
    return _sg_to_sg_eval(src_sg, dst_sg, snapshot).definite_flows
