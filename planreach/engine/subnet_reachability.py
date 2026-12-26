"""Subnet, Route Table (longest-prefix match), VPC Peering, and Associated NACL reachability."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from planreach.engine.nacl_conflicts import EffectiveNACL
from planreach.engine.sg_reachability import PathCheckResult
from planreach.models.flow import FlowRect, FlowSpace, IPSet, PortSet
from planreach.models.network import NetworkSnapshot, Route, RouteTable, Subnet
from planreach.models.report import ReachabilityStatus

_UNSUPPORTED_ROUTE_TARGETS: frozenset[str] = frozenset(
    {
        "transit_gateway",
        "vpc_endpoint",
        "eni",
        "egress_only_igw",
        "vpn_gateway",
        "unsupported_target",
        "other",
    }
)


def _subnet_display_name(sub: Subnet) -> str:
    if sub.name:
        return f"subnet:{sub.name} ({sub.address})"
    return f"subnet:{sub.address}"


def _find_subnet_route_table(subnet: Subnet, snapshot: NetworkSnapshot) -> RouteTable | None:
    """Locate the RouteTable governing `subnet` (explicit association first, else VPC main RT)."""
    for rt in sorted(snapshot.route_tables.values(), key=lambda r: r.address):
        if subnet.address in rt.associated_subnets or (
            subnet.subnet_id and subnet.subnet_id in rt.associated_subnets
        ):
            return rt
    resolved_vpc = snapshot.resolve_ref(subnet.vpc_ref)
    if resolved_vpc:
        for rt in sorted(snapshot.route_tables.values(), key=lambda r: r.address):
            if rt.is_main and snapshot.resolve_ref(rt.vpc_ref) == resolved_vpc:
                return rt
    return None


def _find_subnet_nacl(
    subnet: Subnet,
    snapshot: NetworkSnapshot,
    nacls: dict[str, EffectiveNACL],
) -> tuple[str | None, EffectiveNACL | None, str | None]:
    """Locate the NetworkACL governing `subnet`, returning `(addr, effective_nacl, unknown_reason)`.

    Precedence matches AWS:
      1. Explicit custom `aws_network_acl` association (even when empty -> implicit catch-all DENY).
      2. Explicit `subnet_ids` listing on an `aws_default_network_acl`.
      3. Modeled `aws_default_network_acl` belonging to the subnet's VPC (fallback for unassociated subnets).
      4. If a modeled `aws_default_network_acl` exists without a resolvable VPC (or subnet lacks `vpc_id`),
         fail closed with an `unknown_reason`.
    """
    # 1. Explicit non-default NACL association takes precedence in AWS
    for addr, nacl in sorted(snapshot.nacls.items()):
        if nacl.is_default:
            continue
        if subnet.address in nacl.subnet_refs or (
            subnet.subnet_id and subnet.subnet_id in nacl.subnet_refs
        ):
            if addr in nacls:
                return addr, nacls[addr], None

    # 2. Explicit subnet listing on aws_default_network_acl
    for addr, nacl in sorted(snapshot.nacls.items()):
        if not nacl.is_default:
            continue
        if subnet.address in nacl.subnet_refs or (
            subnet.subnet_id and subnet.subnet_id in nacl.subnet_refs
        ):
            if addr in nacls:
                return addr, nacls[addr], None

    # 3. VPC-level aws_default_network_acl fallback for subnets without an explicit custom NACL
    default_nacls = [
        (addr, nacl) for addr, nacl in sorted(snapshot.nacls.items()) if nacl.is_default
    ]
    if default_nacls:
        sub_vpc = snapshot.resolve_ref(subnet.vpc_ref)
        if sub_vpc:
            matched_defaults = [
                (addr, nacl)
                for addr, nacl in default_nacls
                if snapshot.resolve_ref(nacl.vpc_ref) == sub_vpc
            ]
            if len(matched_defaults) == 1:
                addr = matched_defaults[0][0]
                if addr in nacls:
                    return addr, nacls[addr], None
            elif len(matched_defaults) > 1:
                addrs = ", ".join(a for a, _ in matched_defaults)
                return (
                    None,
                    None,
                    f"Ambiguous default Network ACLs ({addrs}) modeled for VPC `{sub_vpc}`.",
                )
        unresolved_defaults = [addr for addr, nacl in default_nacls if not snapshot.resolve_ref(nacl.vpc_ref)]
        if unresolved_defaults or not sub_vpc:
            addrs = ", ".join(unresolved_defaults or [a for a, _ in default_nacls])
            return (
                None,
                None,
                f"Indeterminate NACL policy for `{_subnet_display_name(subnet)}`: modeled default NACL(s) "
                f"`{addrs}` cannot be unambiguously matched to the subnet's VPC.",
            )

    return None, None, None


def _compute_igw_routed_public_ips(
    rt: RouteTable,
    subnet: Subnet,
    snapshot: NetworkSnapshot,
) -> tuple[IPSet, IPSet, list[str]]:
    """Compute public IPv4/IPv6 space routed via IGW vs. unsupported targets using longest-prefix precedence.

    Returns `(igw_routed_public, unsupported_routed_public, unsupported_target_labels)`.
    Handles split equivalent routes (e.g., 0.0.0.0/1 -> igw-1 + 128.0.0.0/1 -> igw-1),
    dual-stack IPv6 routes, and more-specific non-IGW override routes accurately.
    """
    entries: list[tuple[int, str, str, IPSet]] = []

    # Implicit VPC local route always has highest precedence for VPC CIDR
    resolved_vpc = snapshot.resolve_ref(subnet.vpc_ref)
    if resolved_vpc and resolved_vpc in snapshot.vpcs:
        vpc = snapshot.vpcs[resolved_vpc]
        for local_cidr in (vpc.cidr_block, vpc.ipv6_cidr_block):
            if local_cidr:
                try:
                    net = ipaddress.ip_network(local_cidr, strict=False)
                    entries.append((net.prefixlen + 1000, "local", "local", IPSet.from_cidr(local_cidr)))
                except ValueError:
                    pass

    for route in rt.routes:
        try:
            net = ipaddress.ip_network(route.destination_cidr, strict=False)
        except ValueError:
            continue
        entries.append(
            (net.prefixlen, route.target_type, route.target_ref, IPSet.from_cidr(route.destination_cidr))
        )

    # Longest prefix first (most specific route wins in AWS)
    entries.sort(key=lambda item: item[0], reverse=True)

    covered = IPSet.empty()
    igw_routed = IPSet.empty()
    unsupported_routed = IPSet.empty()
    unsupported_labels: list[str] = []
    for _, target_type, target_ref, r_ips in entries:
        effective = r_ips.subtract(covered)
        if not effective.is_empty():
            if target_type == "igw":
                igw_routed = igw_routed.union(effective)
            elif target_type in _UNSUPPORTED_ROUTE_TARGETS:
                unsupported_routed = unsupported_routed.union(effective)
                lbl = f"{target_type}:{target_ref}"
                if lbl not in unsupported_labels:
                    unsupported_labels.append(lbl)
            covered = covered.union(effective)

    pub = IPSet.public_internet()
    return igw_routed.intersect(pub), unsupported_routed.intersect(pub), unsupported_labels


def _longest_prefix_route(rt: RouteTable | None, dest_cidr: str) -> Route | None:
    """Select the winning route for `dest_cidr` via longest-prefix matching."""
    if rt is None:
        return None
    try:
        target_net = ipaddress.ip_network(dest_cidr, strict=False)
    except ValueError:
        return None

    best_route: Route | None = None
    best_prefix = -1
    for route in rt.routes:
        try:
            r_net = ipaddress.ip_network(route.destination_cidr, strict=False)
        except ValueError:
            continue
        if r_net.version != target_net.version:
            continue
        if target_net.subnet_of(r_net) and r_net.prefixlen > best_prefix:
            best_prefix = r_net.prefixlen
            best_route = route
    return best_route


def _apply_stateless_nacl_bidirectional(
    candidate: FlowSpace,
    fwd_allow: FlowSpace,
    rev_allow: FlowSpace,
) -> tuple[FlowSpace, FlowSpace, list[str]]:
    """Filter `candidate` through NACL forward allow AND classify stateless return-port coverage.

    Returns `(full_allowed, partial_allowed, partial_notes)`:
      - `full_allowed`: flows with complete ephemeral return coverage (`1024-65535`) or non-TCP/UDP.
      - `partial_allowed`: TCP/UDP flows whose reverse NACL allows only a strict subset of `1024-65535`.
    """
    fwd_allowed = candidate.intersect(fwd_allow)
    if fwd_allowed.is_empty():
        return FlowSpace.empty(), FlowSpace.empty(), []

    ephemeral = PortSet.ephemeral_aws()
    full_rects: list[FlowRect] = []
    partial_rects: list[FlowRect] = []
    partial_notes: list[str] = []

    for rect in fwd_allowed.rects:
        if rect.protocol not in ("tcp", "udp"):
            full_rects.append(rect)
            continue
        rev_probe = FlowSpace([FlowRect(rect.protocol, rect.ips, ephemeral)])
        rev_matched = rev_probe.intersect(rev_allow)
        if rev_matched.is_empty():
            continue

        missing = rev_probe.subtract(rev_allow)
        if missing.is_empty():
            full_rects.append(rect)
            continue

        missing_ips = IPSet.empty()
        for m_rect in missing.rects:
            missing_ips = missing_ips.union(m_rect.ips)
        return_ips = IPSet.empty()
        covered_ports = PortSet.empty()
        for r_rect in rev_matched.rects:
            return_ips = return_ips.union(r_rect.ips)
            covered_ports = covered_ports.union(r_rect.ports)

        full_ips = rect.ips.subtract(missing_ips)
        if not full_ips.is_empty():
            full_rects.append(FlowRect(rect.protocol, full_ips, rect.ports))

        partial_ips = rect.ips.intersect(missing_ips).intersect(return_ips)
        if not partial_ips.is_empty():
            partial_rects.append(FlowRect(rect.protocol, partial_ips, rect.ports))
            partial_notes.append(f"{rect.protocol} return ports {covered_ports.format()} (subset of 1024-65535)")

    return FlowSpace(full_rects), FlowSpace(partial_rects), partial_notes


@dataclass
class _SubnetInternetEval:
    allowed_space: FlowSpace
    reason: str
    is_unknown: bool = False
    partial_space: FlowSpace = field(default_factory=FlowSpace.empty)
    partial_reason: str = ""


def _internet_to_subnet_flows(
    subnet: Subnet,
    snapshot: NetworkSnapshot,
    nacls: dict[str, EffectiveNACL],
) -> _SubnetInternetEval:
    """Compute effective Internet -> Subnet FlowSpace enforcing Route Table (IGW) + associated NACL.

    Returns `is_unknown=True` when routing or NACL attributes cannot be determined from the plan
    (e.g., no associated Route Table and no VPC main Route Table modeled, or `after_unknown` values).
    """
    if snapshot.unresolved_routes:
        return _SubnetInternetEval(
            allowed_space=FlowSpace.empty(),
            reason=(
                f"Indeterminate routing for `{_subnet_display_name(subnet)}`: route(s) "
                f"`{', '.join(snapshot.unresolved_routes[:3])}` have unresolvable `route_table_id`."
            ),
            is_unknown=True,
        )
    if snapshot.unresolved_rt_associations:
        return _SubnetInternetEval(
            allowed_space=FlowSpace.empty(),
            reason=(
                f"Indeterminate routing for `{_subnet_display_name(subnet)}`: route table association(s) "
                f"`{', '.join(snapshot.unresolved_rt_associations[:3])}` could not be resolved."
            ),
            is_unknown=True,
        )

    rt = _find_subnet_route_table(subnet, snapshot)
    if rt is None:
        default_rt_addrs = [
            addr for addr, rtype in snapshot.unsupported_network_resources if rtype == "aws_default_route_table"
        ]
        default_rt_note = (
            f" Plan defines unsupported `aws_default_route_table` ({', '.join(default_rt_addrs[:2])})."
            if default_rt_addrs
            else ""
        )
        return _SubnetInternetEval(
            allowed_space=FlowSpace.empty(),
            reason=(
                f"Indeterminate routing for `{_subnet_display_name(subnet)}`: no explicit "
                f"`aws_route_table_association` or VPC main route table is modeled in this plan "
                f"(AWS subnets without an explicit association inherit the VPC's main route table).{default_rt_note}"
            ),
            is_unknown=True,
        )

    if rt.unknown_fields:
        return _SubnetInternetEval(
            allowed_space=FlowSpace.empty(),
            reason=(
                f"Indeterminate routing for `{_subnet_display_name(subnet)}`: Route Table `{rt.address}` "
                f"has plan-time unknown route attribute(s): {', '.join(sorted(rt.unknown_fields))}."
            ),
            is_unknown=True,
        )

    routed_public_ips, unsupported_public_ips, unsupported_labels = _compute_igw_routed_public_ips(
        rt, subnet, snapshot
    )
    if routed_public_ips.is_empty():
        if not unsupported_public_ips.is_empty():
            return _SubnetInternetEval(
                allowed_space=FlowSpace.empty(),
                reason=(
                    f"Indeterminate routing for `{_subnet_display_name(subnet)}`: Route Table `{rt.address}` "
                    f"routes public traffic via unmodeled target(s) `{', '.join(unsupported_labels[:3])}`."
                ),
                is_unknown=True,
            )
        return _SubnetInternetEval(
            allowed_space=FlowSpace.empty(),
            reason=(
                f"Blocked by Route Table `{rt.address}`: no public IPv4/IPv6 CIDR is routed via an "
                f"Internet Gateway (inbound Internet requires an IGW route)."
            ),
            is_unknown=False,
        )

    route_notes: list[str] = []
    if not routed_public_ips.ipv4.is_empty():
        route_notes.append("IPv4 via IGW")
    if not routed_public_ips.ipv6.is_empty():
        route_notes.append("IPv6 via IGW")

    candidate = FlowSpace.from_rule("all", routed_public_ips, PortSet.all())
    unsupported_space = (
        FlowSpace.from_rule("all", unsupported_public_ips, PortSet.all())
        if not unsupported_public_ips.is_empty()
        else FlowSpace.empty()
    )

    if snapshot.unresolved_nacl_rules:
        return _SubnetInternetEval(
            allowed_space=FlowSpace.empty(),
            reason=(
                f"Indeterminate NACL policy for `{_subnet_display_name(subnet)}`: NACL rule(s) "
                f"`{', '.join(snapshot.unresolved_nacl_rules[:3])}` have unresolvable `network_acl_id`."
            ),
            is_unknown=True,
        )
    if snapshot.unresolved_nacl_associations:
        return _SubnetInternetEval(
            allowed_space=FlowSpace.empty(),
            reason=(
                f"Indeterminate NACL policy for `{_subnet_display_name(subnet)}`: NACL association(s) "
                f"`{', '.join(snapshot.unresolved_nacl_associations[:3])}` could not be resolved."
            ),
            is_unknown=True,
        )

    nacl_addr, eff_nacl, nacl_unknown_reason = _find_subnet_nacl(subnet, snapshot, nacls)
    if nacl_unknown_reason is not None:
        return _SubnetInternetEval(
            allowed_space=FlowSpace.empty(),
            reason=nacl_unknown_reason,
            is_unknown=True,
        )
    if eff_nacl is None:
        resolved_vpc = snapshot.resolve_ref(subnet.vpc_ref)
        if not resolved_vpc or resolved_vpc not in snapshot.vpcs:
            return _SubnetInternetEval(
                allowed_space=FlowSpace.empty(),
                reason=(
                    f"Indeterminate NACL policy for `{_subnet_display_name(subnet)}`: no NACL is modeled "
                    f"and parent VPC `{subnet.vpc_ref or '<missing>'}` is not defined in this plan "
                    f"(cannot confirm unmodified AWS default allow-all NACL)."
                ),
                is_unknown=True,
            )
        return _SubnetInternetEval(
            allowed_space=candidate,
            partial_space=unsupported_space,
            partial_reason=(
                f"Public traffic routed via unmodeled target(s) `{', '.join(unsupported_labels[:3])}`."
                if unsupported_labels
                else ""
            ),
            reason=(
                f"Routed ({', '.join(route_notes)}) with unmanaged AWS default allow-all NACL "
                f"for modeled VPC `{resolved_vpc}`."
            ),
            is_unknown=False,
        )

    assert nacl_addr is not None
    nacl_obj = snapshot.nacls.get(nacl_addr)
    if nacl_obj and nacl_obj.unknown_fields:
        return _SubnetInternetEval(
            allowed_space=FlowSpace.empty(),
            reason=(
                f"Indeterminate NACL policy for `{_subnet_display_name(subnet)}`: NACL `{nacl_addr}` "
                f"has plan-time unknown attribute(s): {', '.join(sorted(nacl_obj.unknown_fields))}."
            ),
            is_unknown=True,
        )

    full_eff, partial_eff, partial_notes = _apply_stateless_nacl_bidirectional(
        candidate, eff_nacl.ingress_allow, eff_nacl.egress_allow
    )
    combined_partial = partial_eff.union(unsupported_space)
    partial_reasons: list[str] = []
    if partial_notes:
        partial_reasons.append(
            f"Partial ephemeral return coverage on NACL `{nacl_addr}` ({'; '.join(sorted(set(partial_notes))[:3])}): "
            f"cannot guarantee full reachability or full isolation."
        )
    if unsupported_labels:
        partial_reasons.append(
            f"Public traffic routed via unmodeled target(s) `{', '.join(unsupported_labels[:3])}`."
        )

    if full_eff.is_empty() and combined_partial.is_empty():
        empty_note = (
            " (empty NACL enforces AWS implicit catch-all DENY)"
            if nacl_obj and not nacl_obj.rules
            else " (ingress deny or missing stateless egress return ports 1024-65535)"
        )
        nacl_kind = "default NACL" if (nacl_obj and nacl_obj.is_default) else "custom NACL"
        return _SubnetInternetEval(
            allowed_space=FlowSpace.empty(),
            reason=f"Blocked by {nacl_kind} `{nacl_addr}`{empty_note}.",
            is_unknown=False,
        )
    return _SubnetInternetEval(
        allowed_space=full_eff,
        partial_space=combined_partial,
        partial_reason=" ".join(partial_reasons),
        reason=f"Routed ({', '.join(route_notes)}) and permitted by NACL `{nacl_addr}` (forward + full ephemeral return).",
        is_unknown=False,
    )


def _check_same_vpc_route_override(
    rt: RouteTable | None,
    dest_cidr: str,
    vpc_cidr: str | None,
    direction_label: str,
) -> str | None:
    """Return an UNKNOWN reason if `rt` has unknown routes or a more-specific override of the VPC local route."""
    if rt is None:
        return None
    if rt.unknown_fields:
        return (
            f"Indeterminate same-VPC {direction_label} routing: Route Table `{rt.address}` "
            f"has plan-time unknown route attribute(s): {', '.join(sorted(rt.unknown_fields))}."
        )
    winning = _longest_prefix_route(rt, dest_cidr)
    if winning is None or winning.target_type == "local":
        return None
    if not vpc_cidr:
        return (
            f"Indeterminate same-VPC {direction_label} routing: Route Table `{rt.address}` defines "
            f"route `{winning.destination_cidr} -> {winning.target_type}:{winning.target_ref}` "
            f"and VPC CIDR is unknown."
        )
    try:
        r_net = ipaddress.ip_network(winning.destination_cidr, strict=False)
        v_net = ipaddress.ip_network(vpc_cidr, strict=False)
    except ValueError:
        return None
    if r_net.version == v_net.version and r_net.prefixlen > v_net.prefixlen:
        return (
            f"Indeterminate same-VPC {direction_label} routing: Route Table `{rt.address}` overrides "
            f"the VPC local route (`{vpc_cidr}`) with more-specific route `{winning.destination_cidr}` "
            f"-> `{winning.target_type}:{winning.target_ref}`."
        )
    return None


def _check_subnet_to_subnet(
    src_sub: Subnet,
    dst_sub: Subnet,
    snapshot: NetworkSnapshot,
    nacls: dict[str, EffectiveNACL],
    norm_proto: str,
    req_ports: PortSet,
) -> PathCheckResult:
    """Verify subnet-to-subnet routing (local VPC with override check, or peering) and both subnets' NACLs."""
    if not src_sub.cidr_block or not dst_sub.cidr_block:
        return PathCheckResult(
            status=ReachabilityStatus.UNKNOWN,
            allowed_space=FlowSpace.empty(),
            reason="Cannot evaluate subnet-to-subnet reachability: missing subnet CIDR block(s).",
        )

    src_vpc = snapshot.resolve_ref(src_sub.vpc_ref)
    dst_vpc = snapshot.resolve_ref(dst_sub.vpc_ref)
    if not src_vpc or not dst_vpc:
        return PathCheckResult(
            status=ReachabilityStatus.UNKNOWN,
            allowed_space=FlowSpace.empty(),
            reason=(
                f"Indeterminate routing between `{_subnet_display_name(src_sub)}` and "
                f"`{_subnet_display_name(dst_sub)}`: missing subnet `vpc_id`."
            ),
        )

    if snapshot.unresolved_routes:
        return PathCheckResult(
            status=ReachabilityStatus.UNKNOWN,
            allowed_space=FlowSpace.empty(),
            reason=(
                f"Indeterminate subnet routing: route(s) "
                f"`{', '.join(snapshot.unresolved_routes[:3])}` have unresolvable `route_table_id`."
            ),
        )
    if snapshot.unresolved_rt_associations:
        return PathCheckResult(
            status=ReachabilityStatus.UNKNOWN,
            allowed_space=FlowSpace.empty(),
            reason=(
                f"Indeterminate subnet routing: route table association(s) "
                f"`{', '.join(snapshot.unresolved_rt_associations[:3])}` could not be resolved."
            ),
        )

    same_vpc = src_vpc == dst_vpc
    src_rt = _find_subnet_route_table(src_sub, snapshot)
    dst_rt = _find_subnet_route_table(dst_sub, snapshot)

    if same_vpc:
        default_rt_addrs = [
            addr for addr, rtype in snapshot.unsupported_network_resources if rtype == "aws_default_route_table"
        ]
        if (src_rt is None or dst_rt is None) and default_rt_addrs:
            return PathCheckResult(
                status=ReachabilityStatus.UNKNOWN,
                allowed_space=FlowSpace.empty(),
                reason=(
                    f"Indeterminate same-VPC routing: plan defines unsupported `aws_default_route_table` "
                    f"(`{', '.join(default_rt_addrs[:2])}`) which may contain more-specific routing overrides."
                ),
            )
        vpc_obj = snapshot.vpcs.get(src_vpc)
        vpc_cidr = vpc_obj.cidr_block if vpc_obj else None
        fwd_override = _check_same_vpc_route_override(src_rt, dst_sub.cidr_block, vpc_cidr, "forward")
        if fwd_override:
            return PathCheckResult(
                status=ReachabilityStatus.UNKNOWN,
                allowed_space=FlowSpace.empty(),
                reason=fwd_override,
            )
        rev_override = _check_same_vpc_route_override(dst_rt, src_sub.cidr_block, vpc_cidr, "reverse")
        if rev_override:
            return PathCheckResult(
                status=ReachabilityStatus.UNKNOWN,
                allowed_space=FlowSpace.empty(),
                reason=rev_override,
            )
    else:
        if src_rt is None or dst_rt is None:
            return PathCheckResult(
                status=ReachabilityStatus.UNKNOWN,
                allowed_space=FlowSpace.empty(),
                reason=(
                    f"Indeterminate cross-VPC routing between `{_subnet_display_name(src_sub)}` and "
                    f"`{_subnet_display_name(dst_sub)}`: missing modeled Route Table(s)."
                ),
            )
        if src_rt.unknown_fields or dst_rt.unknown_fields:
            return PathCheckResult(
                status=ReachabilityStatus.UNKNOWN,
                allowed_space=FlowSpace.empty(),
                reason="Indeterminate cross-VPC routing: Route Table has plan-time unknown routes.",
            )
        fwd_r = _longest_prefix_route(src_rt, dst_sub.cidr_block)
        rev_r = _longest_prefix_route(dst_rt, src_sub.cidr_block)
        if (fwd_r and fwd_r.target_type in _UNSUPPORTED_ROUTE_TARGETS) or (
            rev_r and rev_r.target_type in _UNSUPPORTED_ROUTE_TARGETS
        ):
            targets = [
                f"{r.target_type}:{r.target_ref}"
                for r in (fwd_r, rev_r)
                if r and r.target_type in _UNSUPPORTED_ROUTE_TARGETS
            ]
            return PathCheckResult(
                status=ReachabilityStatus.UNKNOWN,
                allowed_space=FlowSpace.empty(),
                reason=(
                    f"Indeterminate cross-VPC routing: route uses unmodeled target(s) `{', '.join(targets)}` "
                    f"(e.g., Transit Gateway, VPC Endpoint/Firewall, or ENI)."
                ),
            )
        if not (fwd_r and fwd_r.target_type == "peering" and rev_r and rev_r.target_type == "peering"):
            return PathCheckResult(
                status=ReachabilityStatus.UNREACHABLE,
                allowed_space=FlowSpace.empty(),
                reason=(
                    f"Blocked by routing: `{_subnet_display_name(src_sub)}` and "
                    f"`{_subnet_display_name(dst_sub)}` are in different VPCs without bidirectional peering routes."
                ),
            )
        fwd_pcx_ref = snapshot.resolve_ref(fwd_r.target_ref)
        rev_pcx_ref = snapshot.resolve_ref(rev_r.target_ref)
        if not fwd_pcx_ref or not rev_pcx_ref or fwd_pcx_ref != rev_pcx_ref:
            return PathCheckResult(
                status=ReachabilityStatus.UNREACHABLE,
                allowed_space=FlowSpace.empty(),
                reason=(
                    f"Blocked by routing: forward route targets peering `{fwd_r.target_ref}` while "
                    f"reverse route targets `{rev_r.target_ref}` (mismatched peering connections)."
                ),
            )
        pcx = snapshot.vpc_peerings.get(fwd_pcx_ref)
        if pcx is None:
            return PathCheckResult(
                status=ReachabilityStatus.UNKNOWN,
                allowed_space=FlowSpace.empty(),
                reason=(
                    f"Indeterminate VPC peering `{fwd_r.target_ref}` between `{src_vpc}` and `{dst_vpc}`: "
                    f"peering connection resource is not modeled in this plan."
                ),
            )
        pcx_vpc = snapshot.resolve_ref(pcx.vpc_ref)
        pcx_peer = snapshot.resolve_ref(pcx.peer_vpc_ref)
        if not pcx_vpc or not pcx_peer:
            return PathCheckResult(
                status=ReachabilityStatus.UNKNOWN,
                allowed_space=FlowSpace.empty(),
                reason=(
                    f"Indeterminate VPC peering `{pcx.address}`: `vpc_id` or `peer_vpc_id` is unknown at plan time."
                ),
            )
        if {pcx_vpc, pcx_peer} != {src_vpc, dst_vpc}:
            return PathCheckResult(
                status=ReachabilityStatus.UNREACHABLE,
                allowed_space=FlowSpace.empty(),
                reason=(
                    f"Blocked by routing: peering connection `{pcx.address}` connects `{pcx_vpc}` and "
                    f"`{pcx_peer}`, not `{src_vpc}` and `{dst_vpc}`."
                ),
            )

    if snapshot.unresolved_nacl_rules:
        return PathCheckResult(
            status=ReachabilityStatus.UNKNOWN,
            allowed_space=FlowSpace.empty(),
            reason=(
                f"Indeterminate subnet NACL evaluation: NACL rule(s) "
                f"`{', '.join(snapshot.unresolved_nacl_rules[:3])}` have unresolvable `network_acl_id`."
            ),
        )
    if snapshot.unresolved_nacl_associations:
        return PathCheckResult(
            status=ReachabilityStatus.UNKNOWN,
            allowed_space=FlowSpace.empty(),
            reason=(
                f"Indeterminate subnet NACL evaluation: NACL association(s) "
                f"`{', '.join(snapshot.unresolved_nacl_associations[:3])}` could not be resolved."
            ),
        )

    src_ips = IPSet.from_cidr(src_sub.cidr_block)
    dst_ips = IPSet.from_cidr(dst_sub.cidr_block)

    # Check source subnet NACL egress (to dst_ips) & return ingress (from dst_ips)
    src_nacl_addr, src_nacl, src_nacl_unk = _find_subnet_nacl(src_sub, snapshot, nacls)
    if src_nacl_unk is not None:
        return PathCheckResult(
            status=ReachabilityStatus.UNKNOWN,
            allowed_space=FlowSpace.empty(),
            reason=src_nacl_unk,
        )
    out_query = FlowSpace.from_rule(norm_proto, dst_ips, req_ports)
    if src_nacl is not None:
        if src_nacl_addr and snapshot.nacls.get(src_nacl_addr) and snapshot.nacls[src_nacl_addr].unknown_fields:
            return PathCheckResult(
                status=ReachabilityStatus.UNKNOWN,
                allowed_space=FlowSpace.empty(),
                reason=f"Indeterminate source subnet NACL `{src_nacl_addr}`: plan-time unknown NACL rules.",
            )
        out_full, out_partial, _ = _apply_stateless_nacl_bidirectional(
            out_query, src_nacl.egress_allow, src_nacl.ingress_allow
        )
        out_eff = out_full.union(out_partial)
        if out_eff.is_empty():
            return PathCheckResult(
                status=ReachabilityStatus.UNREACHABLE,
                allowed_space=FlowSpace.empty(),
                reason=f"Blocked by source subnet NACL `{src_nacl_addr}` (egress or return ingress).",
            )
    else:
        if src_vpc not in snapshot.vpcs:
            return PathCheckResult(
                status=ReachabilityStatus.UNKNOWN,
                allowed_space=FlowSpace.empty(),
                reason=(
                    f"Indeterminate source subnet NACL for `{_subnet_display_name(src_sub)}`: "
                    f"no NACL modeled and parent VPC `{src_vpc}` is not defined in this plan."
                ),
            )
        out_eff = out_query

    # Check destination subnet NACL ingress (from src_ips) & return egress (to src_ips)
    dst_nacl_addr, dst_nacl, dst_nacl_unk = _find_subnet_nacl(dst_sub, snapshot, nacls)
    if dst_nacl_unk is not None:
        return PathCheckResult(
            status=ReachabilityStatus.UNKNOWN,
            allowed_space=FlowSpace.empty(),
            reason=dst_nacl_unk,
        )
    in_query = FlowSpace.from_rule(norm_proto, src_ips, req_ports)
    if dst_nacl is not None:
        if dst_nacl_addr and snapshot.nacls.get(dst_nacl_addr) and snapshot.nacls[dst_nacl_addr].unknown_fields:
            return PathCheckResult(
                status=ReachabilityStatus.UNKNOWN,
                allowed_space=FlowSpace.empty(),
                reason=f"Indeterminate destination subnet NACL `{dst_nacl_addr}`: plan-time unknown NACL rules.",
            )
        in_full, in_partial, _ = _apply_stateless_nacl_bidirectional(
            in_query, dst_nacl.ingress_allow, dst_nacl.egress_allow
        )
        in_eff = in_full.union(in_partial)
        if in_eff.is_empty():
            return PathCheckResult(
                status=ReachabilityStatus.UNREACHABLE,
                allowed_space=FlowSpace.empty(),
                reason=f"Blocked by destination subnet NACL `{dst_nacl_addr}` (ingress or return egress).",
            )
    else:
        if dst_vpc not in snapshot.vpcs:
            return PathCheckResult(
                status=ReachabilityStatus.UNKNOWN,
                allowed_space=FlowSpace.empty(),
                reason=(
                    f"Indeterminate destination subnet NACL for `{_subnet_display_name(dst_sub)}`: "
                    f"no NACL modeled and parent VPC `{dst_vpc}` is not defined in this plan."
                ),
            )
        in_eff = in_query

    # Intersect surviving (protocol, port) sets across BOTH source egress and destination ingress
    # AND classify ephemeral return-port coverage (1024-65535): full -> REACHABLE,
    # empty -> UNREACHABLE, strict subset -> UNKNOWN (partial return connectivity).
    ephemeral = PortSet.ephemeral_aws()

    def _return_ephemeral_ports(nacl_eff: EffectiveNACL | None, direction: str, peer_ips: IPSet, proto: str) -> PortSet:
        if nacl_eff is None:
            return ephemeral
        rev_space = nacl_eff.ingress_allow if direction == "ingress" else nacl_eff.egress_allow
        probe = FlowSpace([FlowRect(proto, peer_ips, ephemeral)])
        matched = probe.intersect(rev_space)
        ports_out = PortSet.empty()
        for r in matched.rects:
            if r.protocol == proto:
                ports_out = ports_out.union(r.ports)
        return ports_out

    src_ports_by_proto: dict[str, PortSet] = {}
    for rect in out_eff.rects:
        src_ports_by_proto[rect.protocol] = (
            src_ports_by_proto[rect.protocol].union(rect.ports)
            if rect.protocol in src_ports_by_proto
            else rect.ports
        )

    full_rects: list[FlowRect] = []
    partial_return_notes: list[str] = []
    return_mismatch = False
    for rect in in_eff.rects:
        src_p = src_ports_by_proto.get(rect.protocol)
        if src_p is None:
            continue
        common_p = rect.ports.intersect(src_p)
        if common_p.is_empty():
            continue
        if rect.protocol in ("tcp", "udp"):
            src_ret = _return_ephemeral_ports(src_nacl, "ingress", dst_ips, rect.protocol)
            dst_ret = _return_ephemeral_ports(dst_nacl, "egress", src_ips, rect.protocol)
            common_ret = src_ret.intersect(dst_ret)
            if common_ret.is_empty():
                return_mismatch = True
                continue
            if common_ret != ephemeral:
                partial_return_notes.append(
                    f"{rect.protocol}:{common_p.format()} only shares ephemeral return ports "
                    f"{common_ret.format()} (subset of 1024-65535)"
                )
                continue
        full_rects.append(FlowRect(rect.protocol, rect.ips, common_p))

    allowed = FlowSpace(full_rects)
    if allowed.is_empty():
        if partial_return_notes:
            return PathCheckResult(
                status=ReachabilityStatus.UNKNOWN,
                allowed_space=FlowSpace.empty(),
                reason=(
                    f"Partial ephemeral return-port coverage between `{_subnet_display_name(src_sub)}` and "
                    f"`{_subnet_display_name(dst_sub)}`: {'; '.join(partial_return_notes[:3])}. "
                    f"Cannot guarantee full reachability or full isolation."
                ),
            )
        if return_mismatch:
            return PathCheckResult(
                status=ReachabilityStatus.UNREACHABLE,
                allowed_space=FlowSpace.empty(),
                reason=(
                    f"Blocked: forward port is permitted, but destination NACL `{dst_nacl_addr or 'default'}` "
                    f"egress and source NACL `{src_nacl_addr or 'default'}` ingress share no common ephemeral return port."
                ),
            )
        return PathCheckResult(
            status=ReachabilityStatus.UNREACHABLE,
            allowed_space=FlowSpace.empty(),
            reason=(
                f"Blocked: no common protocol/port permitted by both source NACL "
                f"`{src_nacl_addr or 'default'}` and destination NACL `{dst_nacl_addr or 'default'}`."
            ),
        )

    route_kind = "VPC local route" if same_vpc else "VPC peering route"
    return PathCheckResult(
        status=ReachabilityStatus.REACHABLE,
        allowed_space=allowed,
        reason=(
            f"Allowed from `{_subnet_display_name(src_sub)}` to `{_subnet_display_name(dst_sub)}` "
            f"on `{allowed.format_summary()}` via {route_kind} and associated NACLs."
        ),
    )
