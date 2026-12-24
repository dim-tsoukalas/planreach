"""Deterministic NACL ordered-rule conflict and stateless return-traffic analyzer."""

from __future__ import annotations

from dataclasses import dataclass

from planreach.models.flow import FlowRect, FlowSpace, IPSet, PortSet
from planreach.models.network import NACLRule, NetworkACL, NetworkSnapshot
from planreach.models.report import Finding, Severity


@dataclass
class EffectiveNACL:
    """Effective allowed and denied FlowSpaces per direction after ordered rule evaluation."""

    ingress_allow: FlowSpace
    ingress_deny: FlowSpace
    egress_allow: FlowSpace
    egress_deny: FlowSpace


def _rule_to_flow_space(rule: NACLRule) -> FlowSpace:
    cidrs: list[str] = []
    if rule.cidr_block:
        cidrs.append(rule.cidr_block)
    if rule.ipv6_cidr_block:
        cidrs.append(rule.ipv6_cidr_block)
    if not cidrs:
        return FlowSpace.empty()
    ips = IPSet.from_cidrs(cidrs)
    ports = PortSet.from_range(rule.from_port, rule.to_port, rule.protocol)
    return FlowSpace.from_rule(rule.protocol, ips, ports)


def compute_effective_nacl(nacl: NetworkACL) -> tuple[EffectiveNACL, list[Finding]]:
    """Evaluate ordered NACL rules per direction and detect shadowing, redundancy, and stateless traps."""
    findings: list[Finding] = []
    label = f"{nacl.address}" + (f" ({nacl.name})" if nacl.name else "")

    dir_allow: dict[str, FlowSpace] = {"ingress": FlowSpace.empty(), "egress": FlowSpace.empty()}
    dir_deny: dict[str, FlowSpace] = {"ingress": FlowSpace.empty(), "egress": FlowSpace.empty()}

    for direction in ("ingress", "egress"):
        rules = [r for r in nacl.rules if r.direction == direction]
        rules.sort(key=lambda r: (r.rule_number, r.source_address))

        seen_numbers: dict[int, NACLRule] = {}
        prior_entries: list[tuple[NACLRule, FlowSpace]] = []
        covered_allow = FlowSpace.empty()
        covered_deny = FlowSpace.empty()

        for rule in rules:
            if rule.rule_number in seen_numbers:
                prev = seen_numbers[rule.rule_number]
                findings.append(
                    Finding(
                        code="NACL_DUPLICATE_RULE_NUMBER",
                        severity=Severity.HIGH,
                        title=f"Duplicate NACL rule number #{rule.rule_number} ({direction})",
                        detail=(
                            f"NACL `{label}` defines multiple {direction} rules with rule_number "
                            f"`#{rule.rule_number}` (`{prev.source_address}` and `{rule.source_address}`)."
                        ),
                        resource=rule.source_address or nacl.address,
                        remediation="Assign distinct rule numbers (e.g., increments of 10 or 100).",
                    )
                )
            seen_numbers[rule.rule_number] = rule

            rule_space = _rule_to_flow_space(rule)
            if rule_space.is_empty():
                continue

            already_covered = covered_allow.union(covered_deny)
            effective = rule_space.subtract(already_covered)

            opposite_prior = covered_deny if rule.action == "allow" else covered_allow
            opposite_overlap = rule_space.intersect(opposite_prior)

            # Identify exact earlier rule numbers that overlap with opposite action
            shadowing_rule_nums = [
                f"#{pr.rule_number} ({pr.action.upper()} {pr.protocol})"
                for pr, pspace in prior_entries
                if pr.action != rule.action and not rule_space.intersect(pspace).is_empty()
            ]
            same_rule_nums = [
                f"#{pr.rule_number} ({pr.action.upper()} {pr.protocol})"
                for pr, pspace in prior_entries
                if pr.action == rule.action and not rule_space.intersect(pspace).is_empty()
            ]

            if effective.is_empty():
                if not opposite_overlap.is_empty():
                    findings.append(
                        Finding(
                            code="NACL_SHADOWED_CONTRADICTION",
                            severity=Severity.HIGH,
                            title=f"Shadowed {rule.action.upper()} rule #{rule.rule_number} in {nacl.address} ({direction})",
                            detail=(
                                f"Rule `#{rule.rule_number}` (`{rule.action.upper()} {rule_space.format_summary()}`) "
                                f"in `{label}` ({direction}) is 100% shadowed by earlier opposite-action rule(s): "
                                f"{', '.join(shadowing_rule_nums)}. Rule `#{rule.rule_number}` will never execute."
                            ),
                            resource=rule.source_address or nacl.address,
                            remediation=(
                                f"Move rule #{rule.rule_number} to a lower rule number than "
                                f"{shadowing_rule_nums[0]} if it is intended to take precedence."
                            ),
                            metadata={
                                "nacl": nacl.address,
                                "direction": direction,
                                "rule_number": rule.rule_number,
                                "shadowed_by": shadowing_rule_nums,
                            },
                        )
                    )
                else:
                    findings.append(
                        Finding(
                            code="NACL_REDUNDANT_RULE",
                            severity=Severity.LOW,
                            title=f"Redundant rule #{rule.rule_number} in {nacl.address} ({direction})",
                            detail=(
                                f"Rule `#{rule.rule_number}` (`{rule.action.upper()} {rule_space.format_summary()}`) "
                                f"in `{label}` ({direction}) is completely subsumed by earlier same-action rule(s): "
                                f"{', '.join(same_rule_nums)}."
                            ),
                            resource=rule.source_address or nacl.address,
                            remediation="Remove the redundant rule to reduce NACL rule bloat.",
                            metadata={
                                "nacl": nacl.address,
                                "direction": direction,
                                "rule_number": rule.rule_number,
                            },
                        )
                    )
            elif not opposite_overlap.is_empty():
                findings.append(
                    Finding(
                        code="NACL_PARTIALLY_SHADOWED",
                        severity=Severity.MEDIUM,
                        title=f"Partially shadowed rule #{rule.rule_number} in {nacl.address} ({direction})",
                        detail=(
                            f"Rule `#{rule.rule_number}` (`{rule.action.upper()} {rule_space.format_summary()}`) "
                            f"in `{label}` ({direction}) is partially overridden on slice "
                            f"`{opposite_overlap.format_summary()}` by earlier rule(s): "
                            f"{', '.join(shadowing_rule_nums)}."
                        ),
                        resource=rule.source_address or nacl.address,
                        remediation="Verify whether the shadowed CIDR/port slice should be reordered ahead of the broader rule.",
                        metadata={
                            "nacl": nacl.address,
                            "direction": direction,
                            "rule_number": rule.rule_number,
                            "shadowed_slice": opposite_overlap.format_summary(),
                        },
                    )
                )

            if rule.action == "allow":
                covered_allow = covered_allow.union(effective)
            else:
                covered_deny = covered_deny.union(effective)
            prior_entries.append((rule, rule_space))

        dir_allow[direction] = covered_allow
        dir_deny[direction] = covered_deny

    eff = EffectiveNACL(
        ingress_allow=dir_allow["ingress"],
        ingress_deny=dir_deny["ingress"],
        egress_allow=dir_allow["egress"],
        egress_deny=dir_deny["egress"],
    )

    # Stateless NACL return-traffic check (TCP & UDP require ephemeral return ports 1024-65535)
    ephemeral = PortSet.ephemeral_aws()
    findings.extend(_check_stateless_return_traps(nacl, label, eff, ephemeral))
    return eff, findings


def _check_stateless_return_traps(
    nacl: NetworkACL,
    label: str,
    eff: EffectiveNACL,
    ephemeral: PortSet,
) -> list[Finding]:
    """Detect TCP/UDP NACL allows whose opposite direction fails to permit ephemeral return ports."""
    findings: list[Finding] = []
    # Only run stateless checks if the NACL actually defines explicit rules (ignore empty stubs)
    if not nacl.rules:
        return findings

    checks = [
        ("ingress", "egress", eff.ingress_allow, eff.egress_allow),
        ("egress", "ingress", eff.egress_allow, eff.ingress_allow),
    ]

    for fwd_dir, rev_dir, fwd_space, rev_space in checks:
        for rect in fwd_space.rects:
            if rect.protocol not in ("tcp", "udp"):
                continue
            # Only flag service-facing rules (touching well-known/registered ports < 1024 or specific app ports)
            # Skip rules that are themselves purely ephemeral return rules (1024-65535)
            if rect.ports.is_subset(ephemeral) and not rect.ports.is_all():
                continue

            required_return = FlowSpace([FlowRect(rect.protocol, rect.ips, ephemeral)])
            missing_return = required_return.subtract(rev_space)
            if not missing_return.is_empty():
                findings.append(
                    Finding(
                        code="NACL_STATELESS_RETURN_TRAP",
                        severity=Severity.HIGH,
                        title=f"Stateless NACL return-traffic trap on {nacl.address} ({fwd_dir} -> {rev_dir})",
                        detail=(
                            f"NACL `{label}` allows `{rect.protocol}:{rect.ports.format()}` on `{fwd_dir}` "
                            f"for `{rect.ips.format(limit=2)}`, but `{rev_dir}` does not allow the required "
                            f"ephemeral return ports (`1024-65535`). Missing `{rev_dir}` coverage: "
                            f"`{missing_return.format_summary(max_items=3)}`."
                        ),
                        resource=nacl.address,
                        remediation=(
                            f"Add an ALLOW {rev_dir} rule on `{nacl.address}` permitting `{rect.protocol}` "
                            f"ports `1024-65535` for `{rect.ips.format(limit=2)}` so return packets are not dropped."
                        ),
                        metadata={
                            "nacl": nacl.address,
                            "forward_direction": fwd_dir,
                            "return_direction": rev_dir,
                            "missing_return": missing_return.format_summary(max_items=3),
                        },
                    )
                )
    return findings


def analyze_all_nacls(snapshot: NetworkSnapshot) -> tuple[dict[str, EffectiveNACL], list[Finding]]:
    """Run NACL conflict and stateless return-traffic checks across every NACL in a snapshot."""
    effective_map: dict[str, EffectiveNACL] = {}
    all_findings: list[Finding] = []
    for addr, nacl in sorted(snapshot.nacls.items()):
        eff, findings = compute_effective_nacl(nacl)
        effective_map[addr] = eff
        all_findings.extend(findings)
    return effective_map, all_findings
