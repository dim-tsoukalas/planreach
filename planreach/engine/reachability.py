"""Top-level point-to-point reachability query entrypoint and compatibility exports.

Delegates Security Group logic to `sg_reachability`, Subnet/Route/NACL logic to
`subnet_reachability`, and Before/After diffing to `connectivity_diff`.
"""

from __future__ import annotations

from planreach.engine.connectivity_diff import compute_connectivity_diff
from planreach.engine.nacl_conflicts import EffectiveNACL
from planreach.engine.sg_reachability import (
    INTERNET_LABEL,
    PathCheckResult,
    _sg_cidr_flows,
    _sg_display_name,
    _sg_public_internet_flows,
    _sg_to_sg_eval,
)
from planreach.engine.subnet_reachability import (
    _check_subnet_to_subnet,
    _internet_to_subnet_flows,
    _subnet_display_name,
)
from planreach.models.flow import FlowSpace, IPSet, PortSet, validate_query_protocol
from planreach.models.network import NetworkSnapshot
from planreach.models.report import ReachabilityStatus

__all__ = [
    "INTERNET_LABEL",
    "PathCheckResult",
    "check_path_reachability",
    "compute_connectivity_diff",
]


def _is_subnet_selector(sel: str, snapshot: NetworkSnapshot) -> bool:
    s = sel.strip()
    if s.startswith("subnet:") or s.startswith("subnet-") or s.startswith("aws_subnet."):
        return True
    if "::aws_subnet." in s:
        return True
    return s in snapshot.subnets


def check_path_reachability(
    snapshot: NetworkSnapshot,
    nacls: dict[str, EffectiveNACL],
    src: str,
    dst: str,
    protocol: str = "tcp",
    ports: str | int | None = None,
) -> PathCheckResult:
    """Deterministically verify if `src` can reach `dst` on `protocol`/`ports` in `snapshot`.

    Returns explicit 3-state outcome: REACHABLE, UNREACHABLE, or UNKNOWN (never silently
    treats missing/ambiguous endpoints as UNREACHABLE).
    """
    norm_proto, proto_err = validate_query_protocol(protocol)
    if norm_proto is None:
        return PathCheckResult(
            status=ReachabilityStatus.UNKNOWN,
            allowed_space=FlowSpace.empty(),
            reason=proto_err or f"Invalid protocol `{protocol}`.",
        )
    try:
        req_ports = PortSet.from_spec(ports)
    except ValueError as exc:
        return PathCheckResult(
            status=ReachabilityStatus.UNKNOWN,
            allowed_space=FlowSpace.empty(),
            reason=f"Invalid port specification `{ports}`: {exc}",
        )
    src_clean = src.strip()
    src_lower = src_clean.lower()

    # Case A: Destination is a Subnet (`subnet:<name>`, `aws_subnet.*`, or `subnet-...`)
    if _is_subnet_selector(dst, snapshot):
        dst_sub, dst_err = snapshot.resolve_subnet(dst)
        if dst_sub is None:
            return PathCheckResult(
                status=ReachabilityStatus.UNKNOWN,
                allowed_space=FlowSpace.empty(),
                reason=dst_err or f"Destination subnet `{dst}` could not be resolved.",
            )

        if src_lower in ("internet", "any", "*", "0.0.0.0/0", "::/0"):
            if src_lower == "0.0.0.0/0":
                req_ips = IPSet.public_ipv4()
            elif src_lower == "::/0":
                req_ips = IPSet.public_ipv6()
            else:
                req_ips = IPSet.public_internet()

            sub_eval = _internet_to_subnet_flows(dst_sub, snapshot, nacls)
            if sub_eval.is_unknown:
                return PathCheckResult(
                    status=ReachabilityStatus.UNKNOWN,
                    allowed_space=FlowSpace.empty(),
                    reason=sub_eval.reason,
                )
            query = FlowSpace.from_rule(norm_proto, req_ips, req_ports)
            matched = query.intersect(sub_eval.allowed_space)
            if not matched.is_empty():
                return PathCheckResult(
                    status=ReachabilityStatus.REACHABLE,
                    allowed_space=matched,
                    reason=(
                        f"Allowed from Internet to `{_subnet_display_name(dst_sub)}` on "
                        f"`{matched.format_summary()}` ({sub_eval.reason})"
                    ),
                )
            partial_matched = query.intersect(sub_eval.partial_space)
            if not partial_matched.is_empty():
                return PathCheckResult(
                    status=ReachabilityStatus.UNKNOWN,
                    allowed_space=FlowSpace.empty(),
                    reason=(
                        f"Indeterminate Internet -> `{_subnet_display_name(dst_sub)}` on "
                        f"`{partial_matched.format_summary()}`: {sub_eval.partial_reason}"
                    ),
                )
            return PathCheckResult(
                status=ReachabilityStatus.UNREACHABLE,
                allowed_space=FlowSpace.empty(),
                reason=f"Blocked from Internet to `{_subnet_display_name(dst_sub)}`: {sub_eval.reason}",
            )

        if _is_subnet_selector(src_clean, snapshot):
            src_sub, src_err = snapshot.resolve_subnet(src_clean)
            if src_sub is None:
                return PathCheckResult(
                    status=ReachabilityStatus.UNKNOWN,
                    allowed_space=FlowSpace.empty(),
                    reason=src_err or f"Source subnet `{src}` could not be resolved.",
                )
            return _check_subnet_to_subnet(src_sub, dst_sub, snapshot, nacls, norm_proto, req_ports)

        return PathCheckResult(
            status=ReachabilityStatus.UNKNOWN,
            allowed_space=FlowSpace.empty(),
            reason=f"Unsupported source `{src}` for Subnet destination `{dst}`; use 'internet' or 'subnet:<name>'.",
        )

    # Case B: Destination is a Security Group
    dst_sg, dst_err = snapshot.resolve_security_group(dst)
    if dst_sg is None:
        return PathCheckResult(
            status=ReachabilityStatus.UNKNOWN,
            allowed_space=FlowSpace.empty(),
            reason=dst_err or f"Destination Security Group `{dst}` not found in modeled snapshot.",
        )

    # B1: Source is Internet (IPv4 + IPv6 + equivalent split CIDRs)
    if src_lower in ("internet", "any", "*", "0.0.0.0/0", "::/0"):
        if src_lower == "0.0.0.0/0":
            req_ips = IPSet.public_ipv4()
        elif src_lower == "::/0":
            req_ips = IPSet.public_ipv6()
        else:
            req_ips = IPSet.public_internet()

        query = FlowSpace.from_rule(norm_proto, req_ips, req_ports)
        allowed = _sg_public_internet_flows(dst_sg)
        matched = query.intersect(allowed)
        if not matched.is_empty():
            return PathCheckResult(
                status=ReachabilityStatus.REACHABLE,
                allowed_space=matched,
                reason=(
                    f"Allowed from Internet to `{_sg_display_name(dst_sg)}` on "
                    f"`{matched.format_summary()}` (Security Group layer)."
                ),
            )
        if "ingress" in dst_sg.unknown_fields or "unknown" in dst_sg.unknown_fields:
            return PathCheckResult(
                status=ReachabilityStatus.UNKNOWN,
                allowed_space=FlowSpace.empty(),
                reason=(
                    f"Indeterminate Security Group ingress on `{_sg_display_name(dst_sg)}`: "
                    f"Terraform `after_unknown` marks ingress attribute(s) unknown until apply "
                    f"({', '.join(sorted(dst_sg.unknown_fields))})."
                ),
            )
        unresolved_in = [
            addr for addr, direction in snapshot.unresolved_sg_rules if direction in ("ingress", "unknown")
        ]
        if unresolved_in:
            return PathCheckResult(
                status=ReachabilityStatus.UNKNOWN,
                allowed_space=FlowSpace.empty(),
                reason=(
                    f"Indeterminate Security Group ingress on `{_sg_display_name(dst_sg)}`: "
                    f"standalone rule(s) `{', '.join(unresolved_in[:3])}` have unresolvable `security_group_id`."
                ),
            )
        return PathCheckResult(
            status=ReachabilityStatus.UNREACHABLE,
            allowed_space=FlowSpace.empty(),
            reason=(
                f"Blocked at Security Group layer: no public IPv4/IPv6 ingress path to "
                f"`{_sg_display_name(dst_sg)}` on `{norm_proto}:{req_ports.format()}`."
            ),
        )

    # B2: Source is explicitly a Security Group selector (`sg:...` or `aws_security_group.*` or `sg-...`)
    explicit_sg_src = (
        src_clean.startswith("sg:")
        or src_clean.startswith("sg-")
        or src_clean.startswith("aws_security_group.")
        or "::aws_security_group." in src_clean
    )
    src_sg, src_sg_err = snapshot.resolve_security_group(src_clean)
    if src_sg is not None:
        query = FlowSpace.from_rule(norm_proto, IPSet.any_all(), req_ports)
        sg_eval = _sg_to_sg_eval(src_sg, dst_sg, snapshot)
        matched = query.intersect(sg_eval.definite_flows)
        if not matched.is_empty():
            return PathCheckResult(
                status=ReachabilityStatus.REACHABLE,
                allowed_space=matched,
                reason=(
                    f"Allowed from `{_sg_display_name(src_sg)}` to `{_sg_display_name(dst_sg)}` "
                    f"on `{norm_proto}:{req_ports.format()}` (Security Group layer)."
                ),
            )
        if (
            "egress" in src_sg.unknown_fields
            or "unknown" in src_sg.unknown_fields
            or "ingress" in dst_sg.unknown_fields
            or "unknown" in dst_sg.unknown_fields
        ):
            return PathCheckResult(
                status=ReachabilityStatus.UNKNOWN,
                allowed_space=FlowSpace.empty(),
                reason=(
                    f"Indeterminate SG-to-SG path `{_sg_display_name(src_sg)}` -> `{_sg_display_name(dst_sg)}`: "
                    f"Terraform `after_unknown` marks egress/ingress rules unknown until apply."
                ),
            )
        if not query.intersect(sg_eval.uncertain_flows).is_empty():
            return PathCheckResult(
                status=ReachabilityStatus.UNKNOWN,
                allowed_space=FlowSpace.empty(),
                reason=(
                    f"Indeterminate SG-to-SG path `{_sg_display_name(src_sg)}` -> `{_sg_display_name(dst_sg)}`: "
                    f"{sg_eval.uncertain_reason}"
                ),
            )
        if snapshot.unresolved_sg_rules:
            unresolved_addrs = [addr for addr, _ in snapshot.unresolved_sg_rules]
            return PathCheckResult(
                status=ReachabilityStatus.UNKNOWN,
                allowed_space=FlowSpace.empty(),
                reason=(
                    f"Indeterminate SG-to-SG path `{_sg_display_name(src_sg)}` -> `{_sg_display_name(dst_sg)}`: "
                    f"standalone rule(s) `{', '.join(unresolved_addrs[:3])}` have unresolvable `security_group_id`."
                ),
            )
        return PathCheckResult(
            status=ReachabilityStatus.UNREACHABLE,
            allowed_space=FlowSpace.empty(),
            reason=(
                f"Blocked at Security Group layer: `{_sg_display_name(src_sg)}` cannot reach "
                f"`{_sg_display_name(dst_sg)}` on `{norm_proto}:{req_ports.format()}` "
                f"(missing egress or ingress rule)."
            ),
        )

    if explicit_sg_src:
        return PathCheckResult(
            status=ReachabilityStatus.UNKNOWN,
            allowed_space=FlowSpace.empty(),
            reason=src_sg_err or f"Source Security Group `{src}` could not be resolved.",
        )

    # B3: Source is a CIDR / IP address (evaluated against full union of SG ingress CIDRs)
    try:
        src_ips = IPSet.from_cidr(src_clean)
    except ValueError:
        return PathCheckResult(
            status=ReachabilityStatus.UNKNOWN,
            allowed_space=FlowSpace.empty(),
            reason=(
                src_sg_err
                or f"Source `{src}` could not be resolved as a Security Group, 'internet', or valid CIDR."
            ),
        )

    query = FlowSpace.from_rule(norm_proto, src_ips, req_ports)
    ingress = _sg_cidr_flows(dst_sg, "ingress")
    matched = query.intersect(ingress)
    if not matched.is_empty():
        return PathCheckResult(
            status=ReachabilityStatus.REACHABLE,
            allowed_space=matched,
            reason=(
                f"Allowed from CIDR `{src_clean}` to `{_sg_display_name(dst_sg)}` on "
                f"`{matched.format_summary()}` (Security Group layer)."
            ),
        )
    if "ingress" in dst_sg.unknown_fields or "unknown" in dst_sg.unknown_fields:
        return PathCheckResult(
            status=ReachabilityStatus.UNKNOWN,
            allowed_space=FlowSpace.empty(),
            reason=(
                f"Indeterminate Security Group ingress on `{_sg_display_name(dst_sg)}`: "
                f"Terraform `after_unknown` marks ingress attribute(s) unknown until apply "
                f"({', '.join(sorted(dst_sg.unknown_fields))})."
            ),
        )
    unresolved_in = [
        addr for addr, direction in snapshot.unresolved_sg_rules if direction in ("ingress", "unknown")
    ]
    if unresolved_in:
        return PathCheckResult(
            status=ReachabilityStatus.UNKNOWN,
            allowed_space=FlowSpace.empty(),
            reason=(
                f"Indeterminate Security Group ingress on `{_sg_display_name(dst_sg)}`: "
                f"standalone rule(s) `{', '.join(unresolved_in[:3])}` have unresolvable `security_group_id`."
            ),
        )
    return PathCheckResult(
        status=ReachabilityStatus.UNREACHABLE,
        allowed_space=FlowSpace.empty(),
        reason=(
            f"Blocked at Security Group layer: CIDR `{src_clean}` cannot reach "
            f"`{_sg_display_name(dst_sg)}` on `{norm_proto}:{req_ports.format()}`."
        ),
    )
