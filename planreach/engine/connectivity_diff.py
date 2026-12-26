"""Symmetric 3-state Before -> After connectivity diff engine."""

from __future__ import annotations

from planreach.engine.nacl_conflicts import EffectiveNACL
from planreach.engine.sg_reachability import (
    INTERNET_LABEL,
    _sg_cidr_flows,
    _sg_display_name,
    _sg_to_sg_eval,
)
from planreach.engine.subnet_reachability import (
    _internet_to_subnet_flows,
    _subnet_display_name,
)
from planreach.models.flow import FlowSpace, IPSet, PortSet
from planreach.models.network import NetworkSnapshot
from planreach.models.report import ConnectivityChange, Severity


def _collect_sg_pairs_of_interest(snapshot: NetworkSnapshot) -> set[tuple[str, str]]:
    """Collect all (src_sg, dst_sg) pairs explicitly referenced by SG rules in `snapshot`."""
    pairs: set[tuple[str, str]] = set()
    for sg in snapshot.security_groups.values():
        for rule in sg.rules:
            if rule.referenced_sg_ref and rule.referenced_sg_ref in snapshot.security_groups:
                if rule.direction == "ingress":
                    pairs.add((rule.referenced_sg_ref, sg.address))
                else:
                    pairs.add((sg.address, rule.referenced_sg_ref))
            if rule.self_ref:
                pairs.add((sg.address, sg.address))
    return pairs


def _collect_edges(
    snapshot: NetworkSnapshot,
    nacls: dict[str, EffectiveNACL],
    extra_sg_pairs: set[tuple[str, str]] | None = None,
) -> tuple[dict[tuple[str, str], FlowSpace], dict[tuple[str, str], tuple[FlowSpace, str]]]:
    """Build normalized effective definite and uncertain edge maps for 3-state diffing."""
    edges: dict[tuple[str, str], FlowSpace] = {}
    sgs = sorted(snapshot.security_groups.values(), key=lambda s: s.address)

    # 1. Security Group layer: Internet (exact public IPv4/IPv6 union) -> SG and private CIDR -> SG
    pub_mask = FlowSpace.from_rule("all", IPSet.public_internet(), PortSet.all())
    for sg in sgs:
        dst_key = sg.address
        total_ingress = _sg_cidr_flows(sg, "ingress")
        if not total_ingress.is_empty():
            public_part = total_ingress.intersect(pub_mask)
            if not public_part.is_empty():
                edges[(INTERNET_LABEL, dst_key)] = public_part

            private_part = total_ingress.subtract(pub_mask)
            for rect in private_part.rects:
                cidr_label = rect.ips.format(limit=2)
                key = (cidr_label, dst_key)
                fs = FlowSpace([rect])
                edges[key] = edges[key].union(fs) if key in edges else fs

    # 2. Security Group -> Security Group edges (definite + uncertain)
    # Evaluate the shared pair universe across both snapshots so CIDR-based replacements
    # never produce false REMOVED or OPENED diffs.
    uncertain_edges: dict[tuple[str, str], tuple[FlowSpace, str]] = {}
    sg_pairs_of_interest = _collect_sg_pairs_of_interest(snapshot)
    if extra_sg_pairs:
        sg_pairs_of_interest |= extra_sg_pairs

    for src_addr, dst_addr in sorted(sg_pairs_of_interest):
        if src_addr not in snapshot.security_groups or dst_addr not in snapshot.security_groups:
            continue
        src_sg = snapshot.security_groups[src_addr]
        dst_sg = snapshot.security_groups[dst_addr]
        sg_eval = _sg_to_sg_eval(src_sg, dst_sg, snapshot)
        if not sg_eval.definite_flows.is_empty():
            edges[(src_addr, dst_addr)] = sg_eval.definite_flows
        if not sg_eval.uncertain_flows.is_empty():
            uncertain_edges[(src_addr, dst_addr)] = (
                sg_eval.uncertain_flows,
                sg_eval.uncertain_reason,
            )

    # 3. Subnet layer: Internet -> Subnet (Route Table IGW + Associated NACL)
    for sub in sorted(snapshot.subnets.values(), key=lambda s: s.address):
        sub_eval = _internet_to_subnet_flows(sub, snapshot, nacls)
        if not sub_eval.is_unknown:
            if not sub_eval.allowed_space.is_empty():
                edges[(INTERNET_LABEL, f"subnet::{sub.address}")] = sub_eval.allowed_space
            if not sub_eval.partial_space.is_empty():
                uncertain_edges[(INTERNET_LABEL, f"subnet::{sub.address}")] = (
                    sub_eval.partial_space,
                    sub_eval.partial_reason or "Partial ephemeral return coverage or unmodeled route target.",
                )

    return edges, uncertain_edges


def _format_endpoint(key: str, before: NetworkSnapshot, after: NetworkSnapshot) -> str:
    if key == INTERNET_LABEL:
        return INTERNET_LABEL
    if key.startswith("subnet::"):
        addr = key[len("subnet::") :]
        sub = after.subnets.get(addr) or before.subnets.get(addr)
        if sub:
            return _subnet_display_name(sub)
        return addr
    sg = after.security_groups.get(key) or before.security_groups.get(key)
    if sg:
        return _sg_display_name(sg)
    return key


def _edge_is_indeterminate_in_after(
    src_key: str,
    dst_key: str,
    after: NetworkSnapshot,
    after_nacls: dict[str, EffectiveNACL],
) -> str | None:
    """Return a reason string if planned ('after') rules governing (src_key -> dst_key) are unknown."""
    if dst_key.startswith("subnet::"):
        addr = dst_key[len("subnet::") :]
        sub = after.subnets.get(addr)
        if sub is not None:
            sub_eval = _internet_to_subnet_flows(sub, after, after_nacls)
            if sub_eval.is_unknown:
                return sub_eval.reason
        return None

    dst_sg = after.security_groups.get(dst_key)
    if dst_sg and ("ingress" in dst_sg.unknown_fields or "unknown" in dst_sg.unknown_fields):
        return (
            f"Cannot confirm change: Terraform `after_unknown` marks ingress on `{dst_sg.address}` "
            f"unknown until apply ({', '.join(sorted(dst_sg.unknown_fields))})."
        )
    if src_key != INTERNET_LABEL and src_key in after.security_groups:
        src_sg = after.security_groups[src_key]
        if "egress" in src_sg.unknown_fields or "unknown" in src_sg.unknown_fields:
            return (
                f"Cannot confirm change: Terraform `after_unknown` marks egress on `{src_sg.address}` "
                f"unknown until apply ({', '.join(sorted(src_sg.unknown_fields))})."
            )
    relevant_unresolved = [
        addr
        for addr, direction in after.unresolved_sg_rules
        if direction in ("ingress", "unknown")
        or (src_key != INTERNET_LABEL and src_key in after.security_groups and direction == "egress")
    ]
    if relevant_unresolved:
        return (
            f"Cannot confirm change: standalone Security Group rule(s) "
            f"`{', '.join(relevant_unresolved[:3])}` have unresolvable `security_group_id`."
        )
    return None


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


def compute_connectivity_diff(
    before: NetworkSnapshot,
    after: NetworkSnapshot,
    before_nacls: dict[str, EffectiveNACL],
    after_nacls: dict[str, EffectiveNACL],
) -> list[ConnectivityChange]:
    """Compute symmetric 3-state before-vs-after connectivity diff (OPENED, REMOVED, INDETERMINATE).

    Preserves uncertainty in BOTH before and after snapshots across all transitions:
      - Blocked -> Reachable    => OPENED
      - Reachable -> Blocked    => REMOVED
      - Reachable -> Unknown    => INDETERMINATE
      - Unknown -> Reachable    => INDETERMINATE
      - Blocked -> Unknown      => INDETERMINATE
      - Unknown -> Blocked      => INDETERMINATE
    """
    shared_sg_pairs = _collect_sg_pairs_of_interest(before) | _collect_sg_pairs_of_interest(after)
    before_def, before_unc = _collect_edges(before, before_nacls, extra_sg_pairs=shared_sg_pairs)
    after_def, after_unc = _collect_edges(after, after_nacls, extra_sg_pairs=shared_sg_pairs)

    all_keys = sorted(
        set(before_def.keys())
        | set(before_unc.keys())
        | set(after_def.keys())
        | set(after_unc.keys())
    )
    changes: list[ConnectivityChange] = []

    for src_key, dst_key in all_keys:
        b_def = before_def.get((src_key, dst_key), FlowSpace.empty())
        b_unc, b_unc_reason = before_unc.get((src_key, dst_key), (FlowSpace.empty(), ""))
        a_def = after_def.get((src_key, dst_key), FlowSpace.empty())
        a_unc, a_unc_reason = after_unc.get((src_key, dst_key), (FlowSpace.empty(), ""))

        b_known_or_unc = b_def.union(b_unc)
        a_known_or_unc = a_def.union(a_unc)

        # 1. Blocked -> Reachable (strictly OPENED)
        opened = a_def.subtract(b_known_or_unc)

        # 2. Reachable -> Blocked (candidate REMOVED unless after is masked by after_unknown)
        raw_removed = b_def.subtract(a_known_or_unc)

        # 3. Uncertain transitions (all symmetric cases!)
        reach_to_unc = b_def.intersect(a_unc)
        unc_to_reach = b_unc.intersect(a_def)
        blocked_to_unc = a_unc.subtract(b_known_or_unc)
        unc_to_blocked = b_unc.subtract(a_known_or_unc)

        src_disp = _format_endpoint(src_key, before, after)
        dst_disp = _format_endpoint(dst_key, before, after)
        layer_hint = "Route Table/NACL" if dst_key.startswith("subnet::") else "Security Group"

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
                        reason=f"Planned {layer_hint} rule addition or expansion",
                        severity=sev,
                    )
                )

        if not raw_removed.is_empty():
            after_unknown_reason = _edge_is_indeterminate_in_after(
                src_key, dst_key, after, after_nacls
            )
            if after_unknown_reason is not None:
                for proto, port_summary in _group_by_protocol(raw_removed):
                    changes.append(
                        ConnectivityChange(
                            change_type="INDETERMINATE",
                            source=src_disp,
                            destination=dst_disp,
                            protocol=proto,
                            ports=port_summary,
                            reason=after_unknown_reason,
                            severity=Severity.HIGH,
                        )
                    )
            else:
                sev = Severity.HIGH if src_key != INTERNET_LABEL else Severity.INFO
                for proto, port_summary in _group_by_protocol(raw_removed):
                    changes.append(
                        ConnectivityChange(
                            change_type="REMOVED",
                            source=src_disp,
                            destination=dst_disp,
                            protocol=proto,
                            ports=port_summary,
                            reason=f"Existing {layer_hint} rule removed or narrowed in plan",
                            severity=sev,
                        )
                    )

        # Emit INDETERMINATE for each uncertain transition with exact explanation
        uncertain_transitions = [
            (reach_to_unc, f"Reachable -> Unknown: {a_unc_reason}"),
            (unc_to_reach, f"Unknown -> Reachable (cannot prove newly opened): {b_unc_reason}"),
            (blocked_to_unc, f"Blocked -> Unknown (newly possible path): {a_unc_reason}"),
            (unc_to_blocked, f"Unknown -> Blocked (cannot prove previously reachable): {b_unc_reason}"),
        ]
        for flow_slice, reason_txt in uncertain_transitions:
            if not flow_slice.is_empty():
                for proto, port_summary in _group_by_protocol(flow_slice):
                    changes.append(
                        ConnectivityChange(
                            change_type="INDETERMINATE",
                            source=src_disp,
                            destination=dst_disp,
                            protocol=proto,
                            ports=port_summary,
                            reason=reason_txt,
                            severity=Severity.HIGH,
                        )
                    )

    return changes
