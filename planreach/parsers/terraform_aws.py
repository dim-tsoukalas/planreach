"""Terraform / OpenTofu AWS VPC Networking plan JSON parser.

Parses `terraform show -json <plan.binary>` into paired `before` and `after`
`NetworkSnapshot` models, resolving `(known after apply)` references using
the plan's `configuration` expression graph and supporting multi-plan merging.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from planreach.models.flow import normalize_protocol
from planreach.models.network import (
    InternetGateway,
    NACLRule,
    NATGateway,
    NetworkACL,
    NetworkSnapshot,
    Route,
    RouteTable,
    SecurityGroup,
    SecurityGroupRule,
    Subnet,
    VPC,
    VPCPeering,
)

# AWS resource types modeled by PlanReach v0.1
SUPPORTED_RESOURCE_TYPES: frozenset[str] = frozenset(
    {
        "aws_vpc",
        "aws_subnet",
        "aws_route_table",
        "aws_route",
        "aws_route_table_association",
        "aws_main_route_table_association",
        "aws_internet_gateway",
        "aws_nat_gateway",
        "aws_vpc_peering_connection",
        "aws_security_group",
        "aws_security_group_rule",
        "aws_vpc_security_group_ingress_rule",
        "aws_vpc_security_group_egress_rule",
        "aws_network_acl",
        "aws_default_network_acl",
        "aws_network_acl_rule",
        "aws_network_acl_association",
    }
)

# AWS networking/policy resources intentionally outside v0.1 scope; surfaced explicitly rather than ignored
UNSUPPORTED_NETWORK_RESOURCE_TYPES: frozenset[str] = frozenset(
    {
        "aws_default_route_table",
        "aws_default_security_group",
        "aws_ec2_transit_gateway",
        "aws_ec2_transit_gateway_route",
        "aws_ec2_transit_gateway_route_table",
        "aws_ec2_transit_gateway_vpc_attachment",
        "aws_networkfirewall_firewall",
        "aws_networkfirewall_firewall_policy",
        "aws_networkfirewall_rule_group",
        "aws_ec2_managed_prefix_list",
        "aws_egress_only_internet_gateway",
        "aws_vpc_endpoint",
        "aws_vpn_gateway",
        "aws_customer_gateway",
        "aws_dx_gateway",
        "aws_vpc_peering_connection_accepter",
    }
)


def _classify_route_target(
    values: dict[str, Any],
    res_address: str,
    config_refs: dict[str, dict[str, str]],
    *,
    inline: bool,
) -> tuple[str, str]:
    """Classify an AWS route target into `(target_type, target_ref)`."""

    def _get(field: str) -> str | None:
        if inline:
            val = values.get(field)
            return str(val).strip() if isinstance(val, str) and val.strip() else None
        return _resolve_field_ref(values, field, res_address, config_refs)

    gw = _get("gateway_id")
    if gw:
        if gw.lower() == "local":
            return "local", "local"
        if gw.startswith("vgw-") or "aws_vpn_gateway." in gw:
            return "vpn_gateway", gw
        return "igw", gw
    nat = _get("nat_gateway_id")
    if nat:
        return "nat", nat
    pcx = _get("vpc_peering_connection_id")
    if pcx:
        return "peering", pcx
    tgw = _get("transit_gateway_id")
    if tgw:
        return "transit_gateway", tgw
    vpce = _get("vpc_endpoint_id")
    if vpce:
        return "vpc_endpoint", vpce
    eni = _get("network_interface_id")
    if eni:
        return "eni", eni
    eigw = _get("egress_only_gateway_id")
    if eigw:
        return "egress_only_igw", eigw
    for extra_field in ("carrier_gateway_id", "local_gateway_id", "core_network_arn", "instance_id"):
        val = _get(extra_field)
        if val:
            return "unsupported_target", val
    return "other", "unknown"


class InvalidTerraformPlanError(ValueError):
    """Raised when an input JSON file is empty or does not match Terraform/OpenTofu plan JSON structure."""


@dataclass
class ParsedPlanPair:
    before: NetworkSnapshot
    after: NetworkSnapshot
    resource_changes: list[dict[str, Any]]


def _extract_tag_name(values: dict[str, Any]) -> str | None:
    tags = values.get("tags") or values.get("tags_all") or {}
    if isinstance(tags, dict):
        name = tags.get("Name") or tags.get("name")
        if isinstance(name, str) and name.strip():
            return name.strip()
    name_val = values.get("name")
    if isinstance(name_val, str) and name_val.strip():
        return name_val.strip()
    return None


def _collect_module_resources(module_obj: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Recursively flatten resources from root_module and all child_modules."""
    if not module_obj or not isinstance(module_obj, dict):
        return []
    out: list[dict[str, Any]] = []
    for res in module_obj.get("resources") or []:
        if isinstance(res, dict):
            out.append(res)
    for child in module_obj.get("child_modules") or []:
        out.extend(_collect_module_resources(child))
    return out


def _strip_index(address: str) -> str:
    """Normalize indexed resource addresses like aws_subnet.priv[0] -> aws_subnet.priv."""
    if "[" in address:
        return address.split("[", 1)[0]
    return address


def _extract_config_info(
    config_obj: dict[str, Any] | None,
) -> tuple[dict[str, dict[str, list[str]]], dict[str, set[str]]]:
    """Extract reference maps and declared HCL expression keys from `plan.configuration`.

    Returns:
      - `ref_map`: `{resource_address: {field_name: [referenced_resource_addresses...]}}`
        (resolves root resources, nested `module_calls`, list references like `subnet_ids`,
        and child-module output references like `module.network.vpc_id`).
      - `declared_expr_keys`: `{resource_address: set_of_configured_expression_names}`
        so omitted Optional+Computed AWS blocks (`ingress`, `egress`, `route`) are
        distinguished from genuinely dynamic/unknown HCL expressions.
    """
    ref_map: dict[str, dict[str, list[str]]] = {}
    declared_expr_keys: dict[str, set[str]] = {}
    module_outputs: dict[str, list[str]] = {}

    def _resolve_raw_refs(refs: list[Any], prefix: str) -> list[str]:
        targets: list[str] = []
        for ref in refs:
            if not isinstance(ref, str):
                continue
            parts = ref.split(".")
            target: str | None = None
            if len(parts) >= 2 and parts[0].startswith("aws_"):
                target = f"{prefix}{parts[0]}.{parts[1]}" if prefix else f"{parts[0]}.{parts[1]}"
            elif len(parts) >= 4 and parts[0] == "module" and parts[2].startswith("aws_"):
                target = ".".join(parts[:4])
            elif len(parts) == 3 and parts[0] == "module":
                mod_out_key = f"{prefix}{ref}" if prefix else ref
                for resolved_out in module_outputs.get(mod_out_key, []):
                    if resolved_out not in targets:
                        targets.append(resolved_out)
                continue
            if target and target not in targets:
                targets.append(target)
        return targets

    def walk_outputs(mod: dict[str, Any] | None, prefix: str = "") -> None:
        if not mod or not isinstance(mod, dict):
            return
        # Resolve nested child modules first so parent outputs can chain if needed
        for call_name, call_obj in (mod.get("module_calls") or {}).items():
            if isinstance(call_obj, dict) and isinstance(call_obj.get("module"), dict):
                child_prefix = f"{prefix}module.{call_name}."
                walk_outputs(call_obj["module"], prefix=child_prefix)
                outputs = call_obj["module"].get("outputs") or {}
                if isinstance(outputs, dict):
                    for out_name, out_obj in outputs.items():
                        if not isinstance(out_obj, dict):
                            continue
                        expr = out_obj.get("expression") or {}
                        refs = expr.get("references") or [] if isinstance(expr, dict) else []
                        resolved = _resolve_raw_refs(refs, child_prefix)
                        if resolved:
                            module_outputs[f"{child_prefix}{out_name}"] = resolved

    def walk_module(mod: dict[str, Any] | None, prefix: str = "") -> None:
        if not mod or not isinstance(mod, dict):
            return
        for res in mod.get("resources") or []:
            if not isinstance(res, dict):
                continue
            addr = res.get("address", "")
            full_addr = f"{prefix}{addr}" if prefix and not addr.startswith("module.") else addr
            expressions = res.get("expressions") or {}
            if isinstance(expressions, dict):
                declared_expr_keys[full_addr] = set(expressions.keys())
            field_refs: dict[str, list[str]] = {}
            for field_name, expr in (expressions.items() if isinstance(expressions, dict) else ()):
                if not isinstance(expr, dict):
                    continue
                refs = expr.get("references") or []
                resolved = _resolve_raw_refs(refs, prefix)
                if resolved:
                    field_refs[field_name] = resolved
            if field_refs:
                ref_map[full_addr] = field_refs

        for call_name, call_obj in (mod.get("module_calls") or {}).items():
            if isinstance(call_obj, dict) and isinstance(call_obj.get("module"), dict):
                walk_module(call_obj["module"], prefix=f"{prefix}module.{call_name}.")

    if config_obj and isinstance(config_obj, dict):
        root_mod = config_obj.get("root_module")
        walk_outputs(root_mod)
        walk_module(root_mod)
    return ref_map, declared_expr_keys


def _resolve_field_ref(
    values: dict[str, Any],
    field_name: str,
    res_address: str,
    config_refs: dict[str, dict[str, list[str]]],
) -> str | None:
    """Resolve a single reference field from planned value or fallback to configuration expression reference."""
    val = values.get(field_name)
    if isinstance(val, str) and val.strip():
        return val.strip()
    exact_refs = config_refs.get(res_address) or config_refs.get(_strip_index(res_address)) or {}
    targets = exact_refs.get(field_name)
    return targets[0] if targets else None


def _resolve_field_refs_list(
    values: dict[str, Any],
    field_name: str,
    res_address: str,
    config_refs: dict[str, dict[str, list[str]]],
) -> list[str]:
    """Resolve a list reference field (e.g., `subnet_ids`) from planned values or configuration refs."""
    val = values.get(field_name)
    if isinstance(val, list):
        concrete = [str(v).strip() for v in val if isinstance(v, str) and v.strip()]
        if concrete:
            return concrete
    exact_refs = config_refs.get(res_address) or config_refs.get(_strip_index(res_address)) or {}
    return list(exact_refs.get(field_name) or [])


def _int_or_none(val: Any) -> int | None:
    if val is None or val == "":
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _build_snapshot_from_resources(
    resources: list[dict[str, Any]],
    config_refs: dict[str, dict[str, list[str]]],
    snapshot: NetworkSnapshot,
) -> None:
    """Populate `snapshot` in two passes: (1) primary entities, (2) standalone rules & associations."""
    deferred: list[dict[str, Any]] = []

    # Pass 1: Primary entities (VPCs, Subnets, SGs, NACLs, Route Tables, Gateways, Peerings)
    for res in resources:
        rtype = res.get("type", "")
        addr = res.get("address", "")
        if rtype in UNSUPPORTED_NETWORK_RESOURCE_TYPES:
            entry = (addr, rtype)
            if entry not in snapshot.unsupported_network_resources:
                snapshot.unsupported_network_resources.append(entry)
            continue
        if rtype not in SUPPORTED_RESOURCE_TYPES:
            continue
        values = res.get("values") or {}
        if not isinstance(values, dict):
            continue

        if rtype == "aws_vpc":
            vpc_id = values.get("id")
            vpc = VPC(
                address=addr,
                vpc_id=vpc_id,
                cidr_block=values.get("cidr_block"),
                ipv6_cidr_block=values.get("ipv6_cidr_block"),
                name=_extract_tag_name(values),
            )
            snapshot.vpcs[addr] = vpc
            if vpc_id:
                snapshot.id_to_address[vpc_id] = addr

        elif rtype == "aws_subnet":
            subnet_id = values.get("id")
            subnet = Subnet(
                address=addr,
                subnet_id=subnet_id,
                vpc_ref=_resolve_field_ref(values, "vpc_id", addr, config_refs),
                cidr_block=values.get("cidr_block"),
                ipv6_cidr_block=values.get("ipv6_cidr_block"),
                name=_extract_tag_name(values),
                map_public_ip_on_launch=bool(values.get("map_public_ip_on_launch", False)),
            )
            snapshot.subnets[addr] = subnet
            if subnet_id:
                snapshot.id_to_address[subnet_id] = addr

        elif rtype == "aws_internet_gateway":
            igw_id = values.get("id")
            igw = InternetGateway(
                address=addr,
                igw_id=igw_id,
                vpc_ref=_resolve_field_ref(values, "vpc_id", addr, config_refs),
            )
            snapshot.internet_gateways[addr] = igw
            if igw_id:
                snapshot.id_to_address[igw_id] = addr

        elif rtype == "aws_nat_gateway":
            nat_id = values.get("id")
            nat = NATGateway(
                address=addr,
                nat_id=nat_id,
                subnet_ref=_resolve_field_ref(values, "subnet_id", addr, config_refs),
            )
            snapshot.nat_gateways[addr] = nat
            if nat_id:
                snapshot.id_to_address[nat_id] = addr

        elif rtype == "aws_vpc_peering_connection":
            pcx_id = values.get("id")
            pcx = VPCPeering(
                address=addr,
                peering_id=pcx_id,
                vpc_ref=_resolve_field_ref(values, "vpc_id", addr, config_refs),
                peer_vpc_ref=_resolve_field_ref(values, "peer_vpc_id", addr, config_refs),
            )
            snapshot.vpc_peerings[addr] = pcx
            if pcx_id:
                snapshot.id_to_address[pcx_id] = addr

        elif rtype == "aws_route_table":
            rt_id = values.get("id")
            routes: list[Route] = []
            for r in values.get("route") or []:
                if not isinstance(r, dict):
                    continue
                dest = r.get("cidr_block") or r.get("ipv6_cidr_block")
                if not dest:
                    continue
                ttype, tref = _classify_route_target(r, addr, config_refs, inline=True)
                routes.append(
                    Route(
                        destination_cidr=str(dest),
                        target_type=ttype,
                        target_ref=tref,
                        source_address=addr,
                    )
                )
            rt = RouteTable(
                address=addr,
                route_table_id=rt_id,
                vpc_ref=_resolve_field_ref(values, "vpc_id", addr, config_refs),
                routes=routes,
            )
            snapshot.route_tables[addr] = rt
            if rt_id:
                snapshot.id_to_address[rt_id] = addr

        elif rtype == "aws_security_group":
            sg_id = values.get("id")
            # If the same cloud SG ID was already registered by another state, merge rules into it
            if sg_id and sg_id in snapshot.id_to_address and snapshot.id_to_address[sg_id] in snapshot.security_groups:
                sg = snapshot.security_groups[snapshot.id_to_address[sg_id]]
            else:
                sg = SecurityGroup(
                    address=addr,
                    sg_id=sg_id,
                    name=_extract_tag_name(values),
                    vpc_ref=_resolve_field_ref(values, "vpc_id", addr, config_refs),
                )
                snapshot.security_groups[addr] = sg
                if sg_id:
                    snapshot.id_to_address[sg_id] = addr
            for direction in ("ingress", "egress"):
                inline_rules = values.get(direction) or []
                if isinstance(inline_rules, list) and len(inline_rules) > 0:
                    if direction == "ingress":
                        sg.has_inline_ingress = True
                    else:
                        sg.has_inline_egress = True
                    for rule in inline_rules:
                        if not isinstance(rule, dict):
                            continue
                        cidrs = [str(c) for c in (rule.get("cidr_blocks") or []) if c]
                        ipv6_cidrs = [str(c) for c in (rule.get("ipv6_cidr_blocks") or []) if c]
                        sg_refs = [str(s) for s in (rule.get("security_groups") or []) if s]
                        self_ref = bool(rule.get("self", False))
                        prefix_lists = [str(p) for p in (rule.get("prefix_list_ids") or []) if p]
                        proto = normalize_protocol(rule.get("protocol"))
                        fp = _int_or_none(rule.get("from_port"))
                        tp = _int_or_none(rule.get("to_port"))
                        desc = str(rule.get("description") or "")

                        if prefix_lists or (not cidrs and not ipv6_cidrs and not sg_refs and not self_ref):
                            sg.unknown_fields.add(direction)
                            sg.unknown_fields.add(f"{addr}.{direction}.unresolved_target")

                        if cidrs or ipv6_cidrs or (not sg_refs and not self_ref):
                            sg.rules.append(
                                SecurityGroupRule(
                                    direction=direction,
                                    protocol=proto,
                                    from_port=fp,
                                    to_port=tp,
                                    cidr_blocks=cidrs,
                                    ipv6_cidr_blocks=ipv6_cidrs,
                                    self_ref=self_ref and not sg_refs,
                                    description=desc,
                                    source_address=addr,
                                    is_inline=True,
                                )
                            )
                        for ref_sg in sg_refs:
                            sg.rules.append(
                                SecurityGroupRule(
                                    direction=direction,
                                    protocol=proto,
                                    from_port=fp,
                                    to_port=tp,
                                    referenced_sg_ref=ref_sg,
                                    description=desc,
                                    source_address=addr,
                                    is_inline=True,
                                )
                            )
                        if self_ref and sg_refs:
                            sg.rules.append(
                                SecurityGroupRule(
                                    direction=direction,
                                    protocol=proto,
                                    from_port=fp,
                                    to_port=tp,
                                    self_ref=True,
                                    description=desc,
                                    source_address=addr,
                                    is_inline=True,
                                )
                            )
            if sg.address not in snapshot.security_groups:
                snapshot.security_groups[sg.address] = sg
            if sg_id and sg_id not in snapshot.id_to_address:
                snapshot.id_to_address[sg_id] = sg.address

        elif rtype in ("aws_network_acl", "aws_default_network_acl"):
            is_default = rtype == "aws_default_network_acl"
            default_acl_id = values.get("default_network_acl_id") if is_default else None
            nacl_id = values.get("id") or default_acl_id
            vpc_ref = _resolve_field_ref(values, "vpc_id", addr, config_refs)
            if not vpc_ref and is_default:
                # `default_network_acl_id` often references `aws_vpc.<name>.default_network_acl_id`
                cfg_default_refs = (
                    config_refs.get(addr) or config_refs.get(_strip_index(addr)) or {}
                ).get("default_network_acl_id") or []
                if cfg_default_refs and ("aws_vpc." in cfg_default_refs[0]):
                    vpc_ref = cfg_default_refs[0]
            nacl = NetworkACL(
                address=addr,
                nacl_id=nacl_id,
                vpc_ref=vpc_ref,
                name=_extract_tag_name(values),
                subnet_refs=_resolve_field_refs_list(values, "subnet_ids", addr, config_refs),
                is_default=is_default,
            )
            for direction in ("ingress", "egress"):
                for rule in values.get(direction) or []:
                    if not isinstance(rule, dict):
                        continue
                    rnum = _int_or_none(rule.get("rule_no"))
                    if rnum is None:
                        continue
                    nacl.rules.append(
                        NACLRule(
                            rule_number=rnum,
                            direction=direction,
                            action=str(rule.get("action") or "allow").lower(),
                            protocol=normalize_protocol(rule.get("protocol")),
                            from_port=_int_or_none(rule.get("from_port")),
                            to_port=_int_or_none(rule.get("to_port")),
                            cidr_block=rule.get("cidr_block"),
                            ipv6_cidr_block=rule.get("ipv6_cidr_block"),
                            source_address=addr,
                            is_inline=True,
                        )
                    )
            snapshot.nacls[addr] = nacl
            if nacl_id:
                snapshot.id_to_address[nacl_id] = addr
            if default_acl_id and default_acl_id != nacl_id:
                snapshot.id_to_address[default_acl_id] = addr

        else:
            deferred.append(res)

    # Pass 2: Standalone rules and associations
    for res in deferred:
        rtype = res.get("type", "")
        addr = res.get("address", "")
        values = res.get("values") or {}
        if not isinstance(values, dict):
            continue

        if rtype in (
            "aws_security_group_rule",
            "aws_vpc_security_group_ingress_rule",
            "aws_vpc_security_group_egress_rule",
        ):
            raw_sg_ref = _resolve_field_ref(values, "security_group_id", addr, config_refs)
            resolved_sg = snapshot.resolve_ref(raw_sg_ref)

            if rtype == "aws_security_group_rule":
                raw_type = values.get("type")
                direction = str(raw_type).strip().lower() if isinstance(raw_type, str) and raw_type.strip() else "unknown"
                proto = normalize_protocol(values.get("protocol"))
                cidrs = [str(c) for c in (values.get("cidr_blocks") or []) if c]
                ipv6_cidrs = [str(c) for c in (values.get("ipv6_cidr_blocks") or []) if c]
                ref_sg = _resolve_field_ref(values, "source_security_group_id", addr, config_refs)
                self_ref = bool(values.get("self", False))
            else:
                direction = "ingress" if rtype.endswith("ingress_rule") else "egress"
                proto = normalize_protocol(values.get("ip_protocol"))
                cidrs = [str(values["cidr_ipv4"])] if values.get("cidr_ipv4") else []
                ipv6_cidrs = [str(values["cidr_ipv6"])] if values.get("cidr_ipv6") else []
                ref_sg = _resolve_field_ref(
                    values, "referenced_security_group_id", addr, config_refs
                )
                self_ref = False

            rule_obj = SecurityGroupRule(
                direction=direction,
                protocol=proto,
                from_port=_int_or_none(values.get("from_port")),
                to_port=_int_or_none(values.get("to_port")),
                cidr_blocks=cidrs,
                ipv6_cidr_blocks=ipv6_cidrs,
                referenced_sg_ref=snapshot.resolve_ref(ref_sg) if ref_sg else None,
                self_ref=self_ref,
                description=str(values.get("description") or ""),
                source_address=addr,
                is_inline=False,
            )

            # Track external target or referenced SG IDs explicitly (never silently drop!)
            has_peer_target = bool(
                rule_obj.cidr_blocks
                or rule_obj.ipv6_cidr_blocks
                or rule_obj.referenced_sg_ref
                or rule_obj.self_ref
            )
            if resolved_sg and resolved_sg in snapshot.security_groups:
                target_sg = snapshot.security_groups[resolved_sg]
                target_sg.rules.append(rule_obj)
                if direction == "ingress":
                    target_sg.has_standalone_ingress = True
                elif direction == "egress":
                    target_sg.has_standalone_egress = True
                else:
                    target_sg.unknown_fields.add("unknown")
                    target_sg.unknown_fields.add(f"{addr}.type")
                if not has_peer_target:
                    target_sg.unknown_fields.add(direction)
                    target_sg.unknown_fields.add(f"{addr}.unresolved_peer")
            elif raw_sg_ref:
                snapshot.external_sg_refs.add(raw_sg_ref)
                # Synthesize external placeholder SG so connectivity diffs still inspect its rules
                ext_addr = f"external:{raw_sg_ref}"
                if ext_addr not in snapshot.security_groups:
                    snapshot.security_groups[ext_addr] = SecurityGroup(
                        address=ext_addr, sg_id=raw_sg_ref, name=raw_sg_ref
                    )
                    snapshot.id_to_address[raw_sg_ref] = ext_addr
                ext_sg = snapshot.security_groups[ext_addr]
                ext_sg.rules.append(rule_obj)
                if not has_peer_target:
                    ext_sg.unknown_fields.add(direction)
                    ext_sg.unknown_fields.add(f"{addr}.unresolved_peer")
            else:
                # Target security_group_id could not be determined at plan time -> fail closed
                entry = (addr, direction if direction in ("ingress", "egress") else "unknown")
                if entry not in snapshot.unresolved_sg_rules:
                    snapshot.unresolved_sg_rules.append(entry)

            if rule_obj.referenced_sg_ref and rule_obj.referenced_sg_ref not in snapshot.security_groups:
                snapshot.external_sg_refs.add(rule_obj.referenced_sg_ref)

        elif rtype == "aws_network_acl_rule":
            raw_nacl_ref = _resolve_field_ref(values, "network_acl_id", addr, config_refs)
            resolved_nacl = snapshot.resolve_ref(raw_nacl_ref)
            rnum = _int_or_none(values.get("rule_number"))
            if not raw_nacl_ref:
                if addr not in snapshot.unresolved_nacl_rules:
                    snapshot.unresolved_nacl_rules.append(addr)
                continue
            if rnum is None:
                if resolved_nacl and resolved_nacl in snapshot.nacls:
                    snapshot.nacls[resolved_nacl].unknown_fields.add(f"{addr}.rule_number")
                else:
                    if addr not in snapshot.unresolved_nacl_rules:
                        snapshot.unresolved_nacl_rules.append(addr)
                continue
            direction = "egress" if bool(values.get("egress", False)) else "ingress"
            nacl_rule = NACLRule(
                rule_number=rnum,
                direction=direction,
                action=str(values.get("rule_action") or "allow").lower(),
                protocol=normalize_protocol(values.get("protocol")),
                from_port=_int_or_none(values.get("from_port")),
                to_port=_int_or_none(values.get("to_port")),
                cidr_block=values.get("cidr_block"),
                ipv6_cidr_block=values.get("ipv6_cidr_block"),
                source_address=addr,
                is_inline=False,
            )
            if resolved_nacl and resolved_nacl in snapshot.nacls:
                snapshot.nacls[resolved_nacl].rules.append(nacl_rule)
            elif raw_nacl_ref:
                ext_addr = f"external:{raw_nacl_ref}"
                if ext_addr not in snapshot.nacls:
                    snapshot.nacls[ext_addr] = NetworkACL(
                        address=ext_addr, nacl_id=raw_nacl_ref, name=raw_nacl_ref
                    )
                    snapshot.id_to_address[raw_nacl_ref] = ext_addr
                snapshot.nacls[ext_addr].rules.append(nacl_rule)

        elif rtype == "aws_network_acl_association":
            raw_nacl = _resolve_field_ref(values, "network_acl_id", addr, config_refs)
            raw_sub = _resolve_field_ref(values, "subnet_id", addr, config_refs)
            resolved_nacl = snapshot.resolve_ref(raw_nacl)
            resolved_sub = snapshot.resolve_ref(raw_sub)
            if resolved_nacl and resolved_nacl in snapshot.nacls and resolved_sub:
                if resolved_sub not in snapshot.nacls[resolved_nacl].subnet_refs:
                    snapshot.nacls[resolved_nacl].subnet_refs.append(resolved_sub)
            else:
                if addr not in snapshot.unresolved_nacl_associations:
                    snapshot.unresolved_nacl_associations.append(addr)

        elif rtype == "aws_route":
            raw_rt = _resolve_field_ref(values, "route_table_id", addr, config_refs)
            resolved_rt = snapshot.resolve_ref(raw_rt)
            dest = values.get("destination_cidr_block") or values.get("destination_ipv6_cidr_block")
            if not raw_rt or resolved_rt not in snapshot.route_tables:
                if addr not in snapshot.unresolved_routes:
                    snapshot.unresolved_routes.append(addr)
            elif dest:
                ttype, tref = _classify_route_target(values, addr, config_refs, inline=False)
                snapshot.route_tables[resolved_rt].routes.append(
                    Route(
                        destination_cidr=str(dest),
                        target_type=ttype,
                        target_ref=tref,
                        source_address=addr,
                    )
                )

        elif rtype == "aws_route_table_association":
            raw_rt = _resolve_field_ref(values, "route_table_id", addr, config_refs)
            raw_sub = _resolve_field_ref(values, "subnet_id", addr, config_refs)
            resolved_rt = snapshot.resolve_ref(raw_rt)
            resolved_sub = snapshot.resolve_ref(raw_sub)
            if resolved_rt and resolved_rt in snapshot.route_tables and resolved_sub:
                if resolved_sub not in snapshot.route_tables[resolved_rt].associated_subnets:
                    snapshot.route_tables[resolved_rt].associated_subnets.append(resolved_sub)
            else:
                # Ignore gateway route table associations (gateway_id instead of subnet_id) unless route_table_id is missing
                if not values.get("gateway_id") or not raw_rt or resolved_rt not in snapshot.route_tables:
                    if addr not in snapshot.unresolved_rt_associations:
                        snapshot.unresolved_rt_associations.append(addr)

        elif rtype == "aws_main_route_table_association":
            raw_rt = _resolve_field_ref(values, "route_table_id", addr, config_refs)
            resolved_rt = snapshot.resolve_ref(raw_rt)
            if resolved_rt and resolved_rt in snapshot.route_tables:
                snapshot.route_tables[resolved_rt].is_main = True
            else:
                if addr not in snapshot.unresolved_rt_associations:
                    snapshot.unresolved_rt_associations.append(addr)

    # Normalize NACL subnet_refs and RouteTable associated_subnets to canonical addresses
    for nacl in snapshot.nacls.values():
        nacl.subnet_refs = sorted(
            {snapshot.resolve_ref(s) or s for s in nacl.subnet_refs}
        )
    for rt in snapshot.route_tables.values():
        rt.associated_subnets = sorted(
            {snapshot.resolve_ref(s) or s for s in rt.associated_subnets}
        )

    # Normalize SG references inside rules after all IDs are registered
    for sg in snapshot.security_groups.values():
        for rule in sg.rules:
            if rule.referenced_sg_ref:
                resolved = snapshot.resolve_ref(rule.referenced_sg_ref)
                if resolved:
                    rule.referenced_sg_ref = resolved
                    if resolved not in snapshot.security_groups and not resolved.startswith("external:"):
                        snapshot.external_sg_refs.add(resolved)


def _resources_from_resource_changes(
    resource_changes: list[dict[str, Any]],
    side: str,  # "before" or "after"
) -> list[dict[str, Any]]:
    """Fallback builder when a plan JSON contains `resource_changes` without `prior_state`/`planned_values`."""
    out: list[dict[str, Any]] = []
    for rc in resource_changes:
        if not isinstance(rc, dict):
            continue
        change = rc.get("change") or {}
        vals = change.get(side)
        if isinstance(vals, dict):
            out.append(
                {
                    "address": rc.get("address", ""),
                    "type": rc.get("type", ""),
                    "values": vals,
                }
            )
    return out


def _compute_plan_namespaces(
    plans: list[dict[str, Any]],
    plan_labels: list[str] | None,
) -> list[str]:
    """Compute order-independent namespace prefixes for multi-plan merges.

    Single-plan inputs use no prefix (''). Multi-plan inputs use unique sanitized file
    stems (when labels are unique) or deterministic content hashes so merging [A, B]
    and [B, A] never overwrites colliding Terraform addresses and yields identical results.
    """
    if len(plans) <= 1:
        return [""] * len(plans)

    if plan_labels and len(plan_labels) == len(plans):
        stems = [
            re.sub(r"[^a-zA-Z0-9_-]+", "_", Path(lbl).stem).strip("_") or "plan"
            for lbl in plan_labels
        ]
        if len(set(stems)) == len(stems):
            return stems

    namespaces: list[str] = []
    seen: dict[str, int] = {}
    for plan in plans:
        digest = hashlib.sha256(
            json.dumps(plan, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()[:8]
        base = f"s_{digest}"
        count = seen.get(base, 0)
        seen[base] = count + 1
        namespaces.append(base if count == 0 else f"{base}_{count}")
    return namespaces


def _namespace_resources(
    resources: list[dict[str, Any]],
    namespace: str,
) -> list[dict[str, Any]]:
    if not namespace:
        return resources
    out: list[dict[str, Any]] = []
    for res in resources:
        cloned = dict(res)
        addr = str(res.get("address") or "")
        cloned["address"] = f"{namespace}::{addr}" if addr else addr
        out.append(cloned)
    return out


def _namespace_config_refs(
    config_refs: dict[str, dict[str, list[str]]],
    namespace: str,
) -> dict[str, dict[str, list[str]]]:
    if not namespace:
        return config_refs
    out: dict[str, dict[str, list[str]]] = {}
    for res_addr, fields in config_refs.items():
        ns_addr = f"{namespace}::{res_addr}"
        out[ns_addr] = {
            fname: [(f"{namespace}::{target}" if "::" not in target else target) for target in targets]
            for fname, targets in fields.items()
        }
    return out


def _namespace_declared_exprs(
    declared_exprs: dict[str, set[str]],
    namespace: str,
) -> dict[str, set[str]]:
    if not namespace:
        return declared_exprs
    return {f"{namespace}::{addr}": set(keys) for addr, keys in declared_exprs.items()}


# Policy-relevant attributes in Terraform `change.after_unknown` that invalidate deterministic guarantees
_SG_UNKNOWN_KEYS: frozenset[str] = frozenset({"ingress", "egress"})
_SG_RULE_UNKNOWN_KEYS: frozenset[str] = frozenset(
    {
        "cidr_blocks",
        "ipv6_cidr_blocks",
        "cidr_ipv4",
        "cidr_ipv6",
        "from_port",
        "to_port",
        "protocol",
        "ip_protocol",
        "referenced_security_group_id",
        "source_security_group_id",
        "security_group_id",
        "type",
        "self",
    }
)
_NACL_UNKNOWN_KEYS: frozenset[str] = frozenset({"ingress", "egress", "subnet_ids"})
_NACL_RULE_UNKNOWN_KEYS: frozenset[str] = frozenset(
    {
        "cidr_block",
        "ipv6_cidr_block",
        "from_port",
        "to_port",
        "protocol",
        "rule_action",
        "rule_number",
        "egress",
        "network_acl_id",
    }
)
_RT_UNKNOWN_KEYS: frozenset[str] = frozenset({"route"})
_ROUTE_UNKNOWN_KEYS: frozenset[str] = frozenset(
    {
        "destination_cidr_block",
        "destination_ipv6_cidr_block",
        "gateway_id",
        "nat_gateway_id",
        "vpc_peering_connection_id",
        "route_table_id",
    }
)


def _has_unknown_value(val: Any) -> bool:
    """Return True if a Terraform `after_unknown` subtree contains any True marker."""
    if val is True:
        return True
    if isinstance(val, dict):
        return any(_has_unknown_value(v) for v in val.values())
    if isinstance(val, list):
        return any(_has_unknown_value(v) for v in val)
    return False


def _extract_after_unknown_map(
    resource_changes: list[dict[str, Any]],
    namespace: str,
) -> dict[str, dict[str, Any]]:
    """Map namespaced resource address -> `change.after_unknown` dict for non-deleted resources."""
    out: dict[str, dict[str, Any]] = {}
    for rc in resource_changes:
        if not isinstance(rc, dict):
            continue
        addr = str(rc.get("address") or "")
        if not addr:
            continue
        change = rc.get("change") or {}
        actions = change.get("actions") or []
        if actions == ["delete"]:
            continue
        au = change.get("after_unknown")
        if isinstance(au, dict) and au:
            ns_addr = f"{namespace}::{addr}" if namespace else addr
            out[ns_addr] = au
    return out


def _apply_after_unknown(
    snapshot: NetworkSnapshot,
    after_resources: list[dict[str, Any]],
    after_unknown_map: dict[str, dict[str, Any]],
    config_refs: dict[str, dict[str, list[str]]],
    declared_expr_keys: dict[str, set[str]] | None = None,
) -> None:
    """Propagate policy-relevant Terraform `after_unknown` flags onto modeled SGs, NACLs, and RouteTables."""
    # Map resource address -> resource dict for standalone rule lookups
    res_by_addr: dict[str, dict[str, Any]] = {
        str(r.get("address") or ""): r for r in after_resources if isinstance(r, dict)
    }
    expr_keys_map = declared_expr_keys or {}

    def _is_omitted_optional_computed(res_addr: str, key: str) -> bool:
        """Return True if `plan.configuration` shows `key` was omitted in HCL (AWS Optional+Computed default)."""
        declared = expr_keys_map.get(res_addr)
        if declared is None:
            declared = expr_keys_map.get(_strip_index(res_addr))
        if declared is None:
            return False
        return key not in declared

    for addr, au in after_unknown_map.items():
        res = res_by_addr.get(addr)
        res_id = (res.get("values") or {}).get("id") if isinstance(res, dict) else None
        canonical_addr = snapshot.resolve_ref(res_id) if res_id else addr
        if canonical_addr not in snapshot.security_groups and canonical_addr not in snapshot.nacls and canonical_addr not in snapshot.route_tables:
            canonical_addr = addr

        if canonical_addr in snapshot.security_groups:
            sg = snapshot.security_groups[canonical_addr]
            for key in _SG_UNKNOWN_KEYS:
                if key in au and _has_unknown_value(au[key]):
                    if _is_omitted_optional_computed(addr, key):
                        continue
                    sg.unknown_fields.add(key)

        elif canonical_addr in snapshot.nacls:
            nacl = snapshot.nacls[canonical_addr]
            for key in _NACL_UNKNOWN_KEYS:
                if key in au and _has_unknown_value(au[key]):
                    if key in ("ingress", "egress") and _is_omitted_optional_computed(addr, key):
                        continue
                    if key == "subnet_ids":
                        if _is_omitted_optional_computed(addr, key):
                            continue
                        # If `subnet_ids` was resolved via configuration refs into modeled subnets, it is known
                        if nacl.subnet_refs and all(s in snapshot.subnets for s in nacl.subnet_refs):
                            continue
                    nacl.unknown_fields.add(key)

        elif canonical_addr in snapshot.route_tables:
            rt = snapshot.route_tables[canonical_addr]
            for key in _RT_UNKNOWN_KEYS:
                if key in au and _has_unknown_value(au[key]):
                    if _is_omitted_optional_computed(addr, key):
                        continue
                    rt.unknown_fields.add(key)

        else:
            if not res:
                continue
            rtype = str(res.get("type") or "")
            values = res.get("values") or {}

            if rtype in (
                "aws_security_group_rule",
                "aws_vpc_security_group_ingress_rule",
                "aws_vpc_security_group_egress_rule",
            ):
                bad_keys = sorted(k for k in _SG_RULE_UNKNOWN_KEYS if k in au and _has_unknown_value(au[k]))
                if not bad_keys:
                    continue
                direction = (
                    "ingress"
                    if rtype.endswith("ingress_rule")
                    else "egress"
                    if rtype.endswith("egress_rule")
                    else str(values.get("type") or "unknown").lower()
                )
                raw_sg_ref = _resolve_field_ref(values, "security_group_id", addr, config_refs)
                resolved_sg = snapshot.resolve_ref(raw_sg_ref)
                # Note: security_group_id alone being unknown when config_refs already resolved it is safe;
                # ignore security_group_id if resolved_sg matched a modeled SG!
                if resolved_sg and resolved_sg in snapshot.security_groups:
                    effective_bad = [k for k in bad_keys if k != "security_group_id"]
                    if "referenced_security_group_id" in effective_bad and _resolve_field_ref(
                        values, "referenced_security_group_id", addr, config_refs
                    ):
                        effective_bad = [k for k in effective_bad if k != "referenced_security_group_id"]
                    if "source_security_group_id" in effective_bad and _resolve_field_ref(
                        values, "source_security_group_id", addr, config_refs
                    ):
                        effective_bad = [k for k in effective_bad if k != "source_security_group_id"]
                    if effective_bad:
                        sg = snapshot.security_groups[resolved_sg]
                        sg.unknown_fields.add(direction)
                        for k in effective_bad:
                            sg.unknown_fields.add(f"{addr}.{k}")
                else:
                    # Standalone SG rule with unknown attributes whose target SG cannot be determined
                    entry = (addr, direction if direction in ("ingress", "egress") else "unknown")
                    if entry not in snapshot.unresolved_sg_rules:
                        snapshot.unresolved_sg_rules.append(entry)

            elif rtype == "aws_network_acl_rule":
                bad_keys = sorted(k for k in _NACL_RULE_UNKNOWN_KEYS if k in au and _has_unknown_value(au[k]))
                if not bad_keys:
                    continue
                raw_nacl_ref = _resolve_field_ref(values, "network_acl_id", addr, config_refs)
                resolved_nacl = snapshot.resolve_ref(raw_nacl_ref)
                if resolved_nacl and resolved_nacl in snapshot.nacls:
                    effective_bad = [k for k in bad_keys if k != "network_acl_id"]
                    if effective_bad:
                        nacl = snapshot.nacls[resolved_nacl]
                        for k in effective_bad:
                            nacl.unknown_fields.add(f"{addr}.{k}")
                else:
                    if addr not in snapshot.unresolved_nacl_rules:
                        snapshot.unresolved_nacl_rules.append(addr)

            elif rtype == "aws_route":
                bad_keys = sorted(k for k in _ROUTE_UNKNOWN_KEYS if k in au and _has_unknown_value(au[k]))
                if not bad_keys:
                    continue
                raw_rt_ref = _resolve_field_ref(values, "route_table_id", addr, config_refs)
                resolved_rt = snapshot.resolve_ref(raw_rt_ref)
                if resolved_rt and resolved_rt in snapshot.route_tables:
                    effective_bad = [k for k in bad_keys if k != "route_table_id"]
                    # Allow gateway_id/nat_gateway_id to be unknown if config_refs resolved the gateway type
                    for gw_key in ("gateway_id", "nat_gateway_id", "vpc_peering_connection_id"):
                        if gw_key in effective_bad and _resolve_field_ref(values, gw_key, addr, config_refs):
                            effective_bad = [k for k in effective_bad if k != gw_key]
                    if effective_bad:
                        rt = snapshot.route_tables[resolved_rt]
                        for k in effective_bad:
                            rt.unknown_fields.add(f"{addr}.{k}")
                else:
                    if addr not in snapshot.unresolved_routes:
                        snapshot.unresolved_routes.append(addr)

            elif rtype == "aws_network_acl_association":
                if any(k in au and _has_unknown_value(au[k]) for k in ("network_acl_id", "subnet_id")):
                    raw_nacl = _resolve_field_ref(values, "network_acl_id", addr, config_refs)
                    raw_sub = _resolve_field_ref(values, "subnet_id", addr, config_refs)
                    resolved_nacl = snapshot.resolve_ref(raw_nacl)
                    resolved_sub = snapshot.resolve_ref(raw_sub)
                    if not (resolved_nacl and resolved_nacl in snapshot.nacls and resolved_sub):
                        if addr not in snapshot.unresolved_nacl_associations:
                            snapshot.unresolved_nacl_associations.append(addr)

            elif rtype in ("aws_route_table_association", "aws_main_route_table_association"):
                assoc_keys = ("route_table_id", "subnet_id") if rtype == "aws_route_table_association" else ("route_table_id", "vpc_id")
                if any(k in au and _has_unknown_value(au[k]) for k in assoc_keys):
                    raw_rt = _resolve_field_ref(values, "route_table_id", addr, config_refs)
                    resolved_rt = snapshot.resolve_ref(raw_rt)
                    if rtype == "aws_route_table_association":
                        raw_sub = _resolve_field_ref(values, "subnet_id", addr, config_refs)
                        resolved_sub = snapshot.resolve_ref(raw_sub)
                        ok = bool(resolved_rt and resolved_rt in snapshot.route_tables and resolved_sub)
                    else:
                        ok = bool(resolved_rt and resolved_rt in snapshot.route_tables)
                    if not ok and addr not in snapshot.unresolved_rt_associations:
                        snapshot.unresolved_rt_associations.append(addr)


_TERRAFORM_PLAN_SECTIONS: frozenset[str] = frozenset(
    {"planned_values", "prior_state", "resource_changes"}
)


def _validate_supported_resource_values(
    rtype: str, values: dict[str, Any], ctx: str
) -> None:
    """Validate critical structural field types on supported AWS networking resources."""
    if rtype == "aws_security_group":
        for direction in ("ingress", "egress"):
            rules = values.get(direction)
            if rules is not None:
                if not isinstance(rules, list):
                    raise InvalidTerraformPlanError(
                        f"Invalid Terraform plan {ctx}: `{direction}` must be a list."
                    )
                for idx, rule in enumerate(rules):
                    if not isinstance(rule, dict):
                        raise InvalidTerraformPlanError(
                            f"Invalid Terraform plan {ctx}: `{direction}[{idx}]` must be an object."
                        )
                    for list_key in ("cidr_blocks", "ipv6_cidr_blocks", "security_groups"):
                        lv = rule.get(list_key)
                        if lv is not None and not isinstance(lv, list):
                            raise InvalidTerraformPlanError(
                                f"Invalid Terraform plan {ctx}: `{direction}[{idx}].{list_key}` must be a list."
                            )
    elif rtype == "aws_security_group_rule":
        for list_key in ("cidr_blocks", "ipv6_cidr_blocks"):
            lv = values.get(list_key)
            if lv is not None and not isinstance(lv, list):
                raise InvalidTerraformPlanError(
                    f"Invalid Terraform plan {ctx}: `{list_key}` must be a list."
                )
    elif rtype in ("aws_network_acl", "aws_default_network_acl"):
        sids = values.get("subnet_ids")
        if sids is not None and not isinstance(sids, list):
            raise InvalidTerraformPlanError(
                f"Invalid Terraform plan {ctx}: `subnet_ids` must be a list."
            )
        for direction in ("ingress", "egress"):
            rules = values.get(direction)
            if rules is not None:
                if not isinstance(rules, list):
                    raise InvalidTerraformPlanError(
                        f"Invalid Terraform plan {ctx}: `{direction}` must be a list."
                    )
                for idx, rule in enumerate(rules):
                    if not isinstance(rule, dict):
                        raise InvalidTerraformPlanError(
                            f"Invalid Terraform plan {ctx}: `{direction}[{idx}]` must be an object."
                        )
    elif rtype == "aws_route_table":
        routes = values.get("route")
        if routes is not None:
            if not isinstance(routes, list):
                raise InvalidTerraformPlanError(
                    f"Invalid Terraform plan {ctx}: `route` must be a list."
                )
            for idx, r in enumerate(routes):
                if not isinstance(r, dict):
                    raise InvalidTerraformPlanError(
                        f"Invalid Terraform plan {ctx}: `route[{idx}]` must be an object."
                    )


def _validate_module_obj(mod: Any, label: str, path: str) -> None:
    """Recursively validate Terraform module JSON structure (`resources` and `child_modules`)."""
    if not isinstance(mod, dict):
        raise InvalidTerraformPlanError(
            f"Invalid Terraform plan `{label}`: `{path}` must be a JSON object."
        )
    if "resources" in mod and mod["resources"] is not None:
        if not isinstance(mod["resources"], list):
            raise InvalidTerraformPlanError(
                f"Invalid Terraform plan `{label}`: `{path}.resources` must be a JSON array."
            )
        for idx, res in enumerate(mod["resources"]):
            rpath = f"{path}.resources[{idx}]"
            if not isinstance(res, dict):
                raise InvalidTerraformPlanError(
                    f"Invalid Terraform plan `{label}`: `{rpath}` must be a JSON object."
                )
            addr = res.get("address")
            rtype = res.get("type")
            if not isinstance(addr, str) or not addr.strip():
                raise InvalidTerraformPlanError(
                    f"Invalid Terraform plan `{label}`: `{rpath}.address` must be a non-empty string."
                )
            if not isinstance(rtype, str) or not rtype.strip():
                raise InvalidTerraformPlanError(
                    f"Invalid Terraform plan `{label}`: `{rpath}.type` must be a non-empty string."
                )
            if "values" in res and res["values"] is not None:
                if not isinstance(res["values"], dict):
                    raise InvalidTerraformPlanError(
                        f"Invalid Terraform plan `{label}`: `{rpath}.values` must be a JSON object."
                    )
                if rtype in SUPPORTED_RESOURCE_TYPES:
                    _validate_supported_resource_values(
                        rtype, res["values"], f"`{label}` ({rpath} `{addr}`)"
                    )
    if "child_modules" in mod and mod["child_modules"] is not None:
        if not isinstance(mod["child_modules"], list):
            raise InvalidTerraformPlanError(
                f"Invalid Terraform plan `{label}`: `{path}.child_modules` must be a JSON array."
            )
        for idx, child in enumerate(mod["child_modules"]):
            _validate_module_obj(child, label, f"{path}.child_modules[{idx}]")


def validate_terraform_plan_dict(plan: Any, label: str = "<plan>") -> None:
    """Strictly validate that `plan` is a non-empty, complete, non-errored Terraform/OpenTofu plan JSON structure."""
    if not isinstance(plan, dict) or not plan:
        raise InvalidTerraformPlanError(
            f"Invalid Terraform plan `{label}`: expected a non-empty JSON object from `terraform show -json`."
        )
    if "errored" in plan and not isinstance(plan["errored"], bool):
        raise InvalidTerraformPlanError(
            f"Invalid Terraform plan `{label}`: `errored` must be a boolean."
        )
    if plan.get("errored") is True:
        raise InvalidTerraformPlanError(
            f"Invalid Terraform plan `{label}`: plan has `errored: true` (upstream `terraform plan` failed)."
        )
    if "complete" in plan and not isinstance(plan["complete"], bool):
        raise InvalidTerraformPlanError(
            f"Invalid Terraform plan `{label}`: `complete` must be a boolean."
        )
    if plan.get("complete") is False:
        raise InvalidTerraformPlanError(
            f"Incomplete Terraform plan `{label}`: plan has `complete: false` "
            f"(e.g., partial/targeted plan or unfinished run) and cannot guarantee full network verification."
        )
    if "format_version" in plan and not isinstance(plan["format_version"], str):
        raise InvalidTerraformPlanError(
            f"Invalid Terraform plan `{label}`: `format_version` must be a string."
        )
    if "planned_values" in plan and plan["planned_values"] is not None:
        pv = plan["planned_values"]
        if not isinstance(pv, dict):
            raise InvalidTerraformPlanError(
                f"Invalid Terraform plan `{label}`: `planned_values` must be a JSON object."
            )
        if "root_module" in pv and pv["root_module"] is not None:
            _validate_module_obj(pv["root_module"], label, "planned_values.root_module")
        if "values" in pv and pv["values"] is not None:
            if not isinstance(pv["values"], dict):
                raise InvalidTerraformPlanError(
                    f"Invalid Terraform plan `{label}`: `planned_values.values` must be a JSON object."
                )
            if "root_module" in pv["values"] and pv["values"]["root_module"] is not None:
                _validate_module_obj(
                    pv["values"]["root_module"], label, "planned_values.values.root_module"
                )
    if "prior_state" in plan and plan["prior_state"] is not None:
        ps = plan["prior_state"]
        if not isinstance(ps, dict):
            raise InvalidTerraformPlanError(
                f"Invalid Terraform plan `{label}`: `prior_state` must be a JSON object."
            )
        if "values" in ps and ps["values"] is not None:
            if not isinstance(ps["values"], dict):
                raise InvalidTerraformPlanError(
                    f"Invalid Terraform plan `{label}`: `prior_state.values` must be a JSON object."
                )
            if "root_module" in ps["values"] and ps["values"]["root_module"] is not None:
                _validate_module_obj(
                    ps["values"]["root_module"], label, "prior_state.values.root_module"
                )
    if "resource_changes" in plan and plan["resource_changes"] is not None:
        rcs = plan["resource_changes"]
        if not isinstance(rcs, list):
            raise InvalidTerraformPlanError(
                f"Invalid Terraform plan `{label}`: `resource_changes` must be a JSON array."
            )
        for idx, rc in enumerate(rcs):
            rc_path = f"resource_changes[{idx}]"
            if not isinstance(rc, dict):
                raise InvalidTerraformPlanError(
                    f"Invalid Terraform plan `{label}`: `{rc_path}` must be a JSON object."
                )
            addr = rc.get("address")
            rtype = rc.get("type")
            if not isinstance(addr, str) or not addr.strip():
                raise InvalidTerraformPlanError(
                    f"Invalid Terraform plan `{label}`: `{rc_path}.address` must be a non-empty string."
                )
            if not isinstance(rtype, str) or not rtype.strip():
                raise InvalidTerraformPlanError(
                    f"Invalid Terraform plan `{label}`: `{rc_path}.type` must be a non-empty string."
                )
            if "change" in rc and rc["change"] is not None:
                ch = rc["change"]
                if not isinstance(ch, dict):
                    raise InvalidTerraformPlanError(
                        f"Invalid Terraform plan `{label}`: `{rc_path}.change` must be a JSON object."
                    )
                if "actions" in ch and ch["actions"] is not None and not isinstance(ch["actions"], list):
                    raise InvalidTerraformPlanError(
                        f"Invalid Terraform plan `{label}`: `{rc_path}.change.actions` must be a list."
                    )
                for side in ("before", "after"):
                    if side in ch and ch[side] is not None:
                        if not isinstance(ch[side], dict):
                            raise InvalidTerraformPlanError(
                                f"Invalid Terraform plan `{label}`: `{rc_path}.change.{side}` must be a JSON object."
                            )
                        if rtype in SUPPORTED_RESOURCE_TYPES:
                            _validate_supported_resource_values(
                                rtype, ch[side], f"`{label}` ({rc_path}.change.{side} `{addr}`)"
                            )
                if "after_unknown" in ch and ch["after_unknown"] is not None:
                    if not isinstance(ch["after_unknown"], (dict, bool)):
                        raise InvalidTerraformPlanError(
                            f"Invalid Terraform plan `{label}`: `{rc_path}.change.after_unknown` must be an object or boolean."
                        )
    if "configuration" in plan and plan["configuration"] is not None:
        cfg = plan["configuration"]
        if not isinstance(cfg, dict):
            raise InvalidTerraformPlanError(
                f"Invalid Terraform plan `{label}`: `configuration` must be a JSON object."
            )
        if "root_module" in cfg and cfg["root_module"] is not None and not isinstance(cfg["root_module"], dict):
            raise InvalidTerraformPlanError(
                f"Invalid Terraform plan `{label}`: `configuration.root_module` must be a JSON object."
            )

    has_valid_section = (
        isinstance(plan.get("planned_values"), dict)
        or isinstance(plan.get("prior_state"), dict)
        or isinstance(plan.get("resource_changes"), list)
    )
    if not has_valid_section:
        raise InvalidTerraformPlanError(
            f"Invalid Terraform plan `{label}`: missing required Terraform plan sections "
            f"(`planned_values` object, `prior_state` object, or `resource_changes` list)."
        )


def parse_plan_dicts(
    plans: list[dict[str, Any]],
    plan_labels: list[str] | None = None,
) -> ParsedPlanPair:
    """Parse one or more Terraform plan JSON dicts into merged Before/After NetworkSnapshots."""
    if not plans:
        raise InvalidTerraformPlanError("No Terraform plan inputs were provided.")
    for idx, plan in enumerate(plans):
        lbl = plan_labels[idx] if (plan_labels and idx < len(plan_labels)) else f"plan[{idx}]"
        validate_terraform_plan_dict(plan, label=lbl)

    before_snap = NetworkSnapshot()
    after_snap = NetworkSnapshot()
    all_changes: list[dict[str, Any]] = []
    namespaces = _compute_plan_namespaces(plans, plan_labels)

    merged_before_res: list[dict[str, Any]] = []
    merged_after_res: list[dict[str, Any]] = []
    merged_refs: dict[str, dict[str, list[str]]] = {}
    merged_declared_exprs: dict[str, set[str]] = {}
    merged_after_unknown: dict[str, dict[str, Any]] = {}

    # Sort plan entries by namespace before building snapshots so merging is strictly order-independent
    indexed_entries: list[tuple[str, dict[str, Any]]] = sorted(
        zip(namespaces, plans), key=lambda pair: pair[0]
    )

    for ns, plan in indexed_entries:
        raw_refs, raw_declared = _extract_config_info(plan.get("configuration"))
        config_refs = _namespace_config_refs(raw_refs, ns)
        declared_exprs = _namespace_declared_exprs(raw_declared, ns)
        rchanges = plan.get("resource_changes") or []
        all_changes.extend(rchanges)
        merged_after_unknown.update(_extract_after_unknown_map(rchanges, ns))

        prior_root = ((plan.get("prior_state") or {}).get("values") or {}).get("root_module")
        planned_root = (plan.get("planned_values") or {}).get("root_module")
        if planned_root is None:
            planned_root = ((plan.get("planned_values") or {}).get("values") or {}).get("root_module")

        before_res = _collect_module_resources(prior_root)
        if not before_res and rchanges:
            before_res = _resources_from_resource_changes(rchanges, "before")

        after_res = _collect_module_resources(planned_root)
        if not after_res and rchanges:
            after_res = _resources_from_resource_changes(rchanges, "after")

        merged_before_res.extend(_namespace_resources(before_res, ns))
        merged_after_res.extend(_namespace_resources(after_res, ns))
        merged_refs.update(config_refs)
        merged_declared_exprs.update(declared_exprs)

    _build_snapshot_from_resources(merged_before_res, merged_refs, before_snap)
    _build_snapshot_from_resources(merged_after_res, merged_refs, after_snap)
    _apply_after_unknown(
        after_snap, merged_after_res, merged_after_unknown, merged_refs, merged_declared_exprs
    )

    return ParsedPlanPair(
        before=before_snap,
        after=after_snap,
        resource_changes=all_changes,
    )


def load_terraform_plans(plan_paths: list[str | Path]) -> ParsedPlanPair:
    """Load and parse one or more `terraform show -json` files from disk."""
    dicts: list[dict[str, Any]] = []
    labels: list[str] = []
    for p in plan_paths:
        path = Path(p)
        if not path.exists():
            raise FileNotFoundError(f"Terraform plan JSON file not found: {path}")
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            raise ValueError(f"Expected JSON object in Terraform plan file: {path}")
        dicts.append(data)
        labels.append(str(path))
    return parse_plan_dicts(dicts, plan_labels=labels)
