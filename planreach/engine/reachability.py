"""Deterministic before-vs-after reachability graph and path verification engine."""

from __future__ import annotations

from dataclasses import dataclass

from planreach.engine.nacl_conflicts import EffectiveNACL
from planreach.models.flow import FlowSpace, IPSet, PortSet, normalize_protocol
from planreach.models.network import NetworkSnapshot, SecurityGroup
from planreach.models.report import ConnectivityChange, Severity

INTERNET_LABEL = "0.0.0.0/0 (Internet)"


@dataclass
class PathCheckResult:
    reachable: bool
    allowed_space: FlowSpace
    reason: str


def _sg_display_name(sg: SecurityGroup) -> str:
    if sg.name and not sg.address.startswith("external:"):
        return f"sg:{sg.name} ({sg.address})"
    return sg.address


def _sg_cidr_flows(sg: SecurityGroup, direction: str) -> FlowSpace:
    """Union of all CIDR-based flows (IPv4/IPv6) for an SG in a given direction."""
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


def _sg_to_sg_flows(src_sg: SecurityGroup, dst_sg: SecurityGroup) -> FlowSpace:
    """Compute effective stateful FlowSpace allowed from src_sg -> dst_sg.

    In AWS, traffic from src_sg to dst_sg succeeds iff:
      1. src_sg permits egress (either targeting dst_sg directly, self if same SG,
         or via broad CIDR e.g. 0.0.0.0/0 / VPC CIDR).
      2. dst_sg permits ingress (either referencing src_sg directly, self if same SG,
         or via broad CIDR e.g. 0.0.0.0/0).
    """
    src_egress = FlowSpace.empty()
    for rule in src_sg.rules:
        if rule.direction != "egress":
            continue
        matches_dst = (
            (rule.referenced_sg_ref == dst_sg.address)
            or (rule.self_ref and src_sg.address == dst_sg.address)
            or bool(rule.cidr_blocks)
            or bool(rule.ipv6_cidr_blocks)
        )
        if not matches_dst:
            continue
        ports = PortSet.from_range(rule.from_port, rule.to_port, rule.protocol)
        # Use a canonical wildcard IP token for SG-to-SG graph edges
        src_egress = src_egress.union(FlowSpace.from_rule(rule.protocol, IPSet.any_ipv4(), ports))

    if src_egress.is_empty():
        return FlowSpace.empty()

    dst_ingress = FlowSpace.empty()
    for rule in dst_sg.rules:
        if rule.direction != "ingress":
            continue
        matches_src = (
            (rule.referenced_sg_ref == src_sg.address)
            or (rule.self_ref and src_sg.address == dst_sg.address)
            or any(c in ("0.0.0.0/0", "::/0") for c in (*rule.cidr_blocks, *rule.ipv6_cidr_blocks))
        )
        if not matches_src:
            continue
        ports = PortSet.from_range(rule.from_port, rule.to_port, rule.protocol)
        dst_ingress = dst_ingress.union(FlowSpace.from_rule(rule.protocol, IPSet.any_ipv4(), ports))

    return src_egress.intersect(dst_ingress)


def _internet_to_sg_flows(sg: SecurityGroup, snapshot: NetworkSnapshot, nacls: dict[str, EffectiveNACL]) -> FlowSpace:
    """Compute effective FlowSpace reachable from Internet (0.0.0.0/0 or ::/0) -> SG.

    Evaluated conservatively at the Security Group layer (never falsely masked by
    unassociated subnet NACLs).
    """
    _ = (snapshot, nacls)
    pub_space = FlowSpace.empty()
    for rule in sg.rules:
        if rule.direction != "ingress":
            continue
        pub_cidrs = [c for c in (*rule.cidr_blocks, *rule.ipv6_cidr_blocks) if c in ("0.0.0.0/0", "::/0")]
        if not pub_cidrs:
            continue
        ips = IPSet.from_cidrs(pub_cidrs)
        ports = PortSet.from_range(rule.from_port, rule.to_port, rule.protocol)
        pub_space = pub_space.union(FlowSpace.from_rule(rule.protocol, ips, ports))

    return pub_space


def _collect_edges(
    snapshot: NetworkSnapshot,
    nacls: dict[str, EffectiveNACL],
) -> dict[tuple[str, str], FlowSpace]:
    """Build normalized effective edge map {(src_label, dst_label): FlowSpace} for diffing."""
    edges: dict[tuple[str, str], FlowSpace] = {}
    sgs = sorted(snapshot.security_groups.values(), key=lambda s: s.address)

    # 1. Internet -> SG and private CIDR -> SG
    for sg in sgs:
        dst_key = sg.address
        inet_space = _internet_to_sg_flows(sg, snapshot, nacls)
        if not inet_space.is_empty():
            edges[(INTERNET_LABEL, dst_key)] = inet_space

        # Non-internet explicit CIDR ingress rules
        for rule in sg.rules:
            if rule.direction != "ingress":
                continue
            for cidr in (*rule.cidr_blocks, *rule.ipv6_cidr_blocks):
                if cidr in ("0.0.0.0/0", "::/0"):
                    continue
                ips = IPSet.from_cidr(cidr)
                ports = PortSet.from_range(rule.from_port, rule.to_port, rule.protocol)
                fs = FlowSpace.from_rule(rule.protocol, ips, ports)
                key = (cidr, dst_key)
                edges[key] = edges[key].union(fs) if key in edges else fs

    # 2. SG -> SG (only emit edges where an explicit SG reference exists in either direction or self)
    sg_pairs_of_interest: set[tuple[str, str]] = set()
    for sg in sgs:
        for rule in sg.rules:
            if rule.referenced_sg_ref and rule.referenced_sg_ref in snapshot.security_groups:
                if rule.direction == "ingress":
                    sg_pairs_of_interest.add((rule.referenced_sg_ref, sg.address))
                else:
                    sg_pairs_of_interest.add((sg.address, rule.referenced_sg_ref))
            if rule.self_ref:
                sg_pairs_of_interest.add((sg.address, sg.address))

    for src_addr, dst_addr in sorted(sg_pairs_of_interest):
        src_sg = snapshot.security_groups[src_addr]
        dst_sg = snapshot.security_groups[dst_addr]
        fs = _sg_to_sg_flows(src_sg, dst_sg)
        if not fs.is_empty():
            edges[(src_addr, dst_addr)] = fs

    return edges


def _format_endpoint(key: str, before: NetworkSnapshot, after: NetworkSnapshot) -> str:
    if key == INTERNET_LABEL:
        return INTERNET_LABEL
    sg = after.security_groups.get(key) or before.security_groups.get(key)
    if sg:
        return _sg_display_name(sg)
    return key


def compute_connectivity_diff(
    before: NetworkSnapshot,
    after: NetworkSnapshot,
    before_nacls: dict[str, EffectiveNACL],
    after_nacls: dict[str, EffectiveNACL],
) -> list[ConnectivityChange]:
    """Compute exact before-vs-after connectivity diff (OPENED and REMOVED flows)."""
    before_edges = _collect_edges(before, before_nacls)
    after_edges = _collect_edges(after, after_nacls)

    all_keys = sorted(set(before_edges.keys()) | set(after_edges.keys()))
    changes: list[ConnectivityChange] = []

    for src_key, dst_key in all_keys:
        b_space = before_edges.get((src_key, dst_key), FlowSpace.empty())
        a_space = after_edges.get((src_key, dst_key), FlowSpace.empty())

        opened = a_space.subtract(b_space)
        removed = b_space.subtract(a_space)

        src_disp = _format_endpoint(src_key, before, after)
        dst_disp = _format_endpoint(dst_key, before, after)

        if not opened.is_empty():
            sev = Severity.HIGH if src_key == INTERNET_LABEL else Severity.MEDIUM
            for proto, port_summary in _group_by_protocol(opened):
                changes.append(
                    ConnectivityChange(
                        change_type="OPENED",
                        source=src_disp,
                        destination=dst_disp,
                        protocol=proto,
                        ports=port_summary,
                        reason="Planned SG/NACL rule addition or expansion",
                        severity=sev,
                    )
                )

        if not removed.is_empty():
            # Breaking an existing SG-to-SG service path is a major outage risk
            sev = Severity.HIGH if src_key != INTERNET_LABEL else Severity.INFO
            for proto, port_summary in _group_by_protocol(removed):
                changes.append(
                    ConnectivityChange(
                        change_type="REMOVED",
                        source=src_disp,
                        destination=dst_disp,
                        protocol=proto,
                        ports=port_summary,
                        reason="Existing SG/NACL rule removed or narrowed in plan",
                        severity=sev,
                    )
                )

    return changes


def _group_by_protocol(space: FlowSpace) -> list[tuple[str, str]]:
    by_proto: dict[str, PortSet] = {}
    for rect in space.rects:
        by_proto[rect.protocol] = (
            by_proto[rect.protocol].union(rect.ports) if rect.protocol in by_proto else rect.ports
        )
    if set(by_proto.keys()) == {"tcp", "udp", "icmp", "other"} and all(
        p.is_all() for p in by_proto.values()
    ):
        return [("all", "0-65535 (all)")]
    return [(proto, ports.format()) for proto, ports in sorted(by_proto.items())]


def check_path_reachability(
    snapshot: NetworkSnapshot,
    nacls: dict[str, EffectiveNACL],
    src: str,
    dst: str,
    protocol: str = "tcp",
    ports: str | int | None = None,
) -> PathCheckResult:
    """Deterministically verify if `src` can reach `dst` on `protocol`/`ports` in `snapshot`."""
    norm_proto = normalize_protocol(protocol)
    req_ports = PortSet.from_spec(ports)
    dst_sg = snapshot.find_security_group(dst)

    if dst_sg is None:
        return PathCheckResult(
            reachable=False,
            allowed_space=FlowSpace.empty(),
            reason=f"Destination Security Group `{dst}` not found in modeled snapshot.",
        )

    src_clean = src.strip().lower()
    if src_clean in ("internet", "0.0.0.0/0", "::/0", "any", "*"):
        req_ips = IPSet.any_ipv4() if src_clean != "::/0" else IPSet.any_ipv6()
        query = FlowSpace.from_rule(norm_proto, req_ips, req_ports)
        allowed = _internet_to_sg_flows(dst_sg, snapshot, nacls)
        matched = query.intersect(allowed)
        if not matched.is_empty():
            return PathCheckResult(
                reachable=True,
                allowed_space=matched,
                reason=f"Allowed from Internet to `{_sg_display_name(dst_sg)}` on `{matched.format_summary()}`.",
            )
        return PathCheckResult(
            reachable=False,
            allowed_space=FlowSpace.empty(),
            reason=f"Blocked: no public internet ingress path to `{_sg_display_name(dst_sg)}` on `{norm_proto}:{req_ports.format()}`.",
        )

    # Check if source is a Security Group
    src_sg = snapshot.find_security_group(src)
    if src_sg is not None:
        query = FlowSpace.from_rule(norm_proto, IPSet.any_ipv4(), req_ports)
        allowed = _sg_to_sg_flows(src_sg, dst_sg)
        matched = query.intersect(allowed)
        if not matched.is_empty():
            return PathCheckResult(
                reachable=True,
                allowed_space=matched,
                reason=(
                    f"Allowed from `{_sg_display_name(src_sg)}` to `{_sg_display_name(dst_sg)}` "
                    f"on `{norm_proto}:{req_ports.format()}`."
                ),
            )
        return PathCheckResult(
            reachable=False,
            allowed_space=FlowSpace.empty(),
            reason=(
                f"Blocked: `{_sg_display_name(src_sg)}` cannot reach `{_sg_display_name(dst_sg)}` "
                f"on `{norm_proto}:{req_ports.format()}` (missing egress or ingress rule)."
            ),
        )

    # Otherwise treat source as CIDR block
    try:
        src_ips = IPSet.from_cidr(src)
    except ValueError:
        return PathCheckResult(
            reachable=False,
            allowed_space=FlowSpace.empty(),
            reason=f"Source `{src}` could not be resolved as a Security Group, 'internet', or CIDR.",
        )

    query = FlowSpace.from_rule(norm_proto, src_ips, req_ports)
    ingress = _sg_cidr_flows(dst_sg, "ingress")
    matched = query.intersect(ingress)
    if not matched.is_empty():
        return PathCheckResult(
            reachable=True,
            allowed_space=matched,
            reason=f"Allowed from CIDR `{src}` to `{_sg_display_name(dst_sg)}` on `{matched.format_summary()}`.",
        )
    return PathCheckResult(
        reachable=False,
        allowed_space=FlowSpace.empty(),
        reason=f"Blocked: CIDR `{src}` cannot reach `{_sg_display_name(dst_sg)}` on `{norm_proto}:{req_ports.format()}`.",
    )
