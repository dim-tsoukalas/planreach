"""Typed cloud network topology models extracted from Terraform/OpenTofu plan JSON."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class VPC:
    address: str
    vpc_id: str | None = None
    cidr_block: str | None = None
    ipv6_cidr_block: str | None = None
    name: str | None = None


@dataclass
class Subnet:
    address: str
    subnet_id: str | None = None
    vpc_ref: str | None = None
    cidr_block: str | None = None
    ipv6_cidr_block: str | None = None
    name: str | None = None
    map_public_ip_on_launch: bool = False


@dataclass
class Route:
    destination_cidr: str
    target_type: str  # "igw", "nat", "peering", "local", "other"
    target_ref: str
    source_address: str


@dataclass
class RouteTable:
    address: str
    route_table_id: str | None = None
    vpc_ref: str | None = None
    routes: list[Route] = field(default_factory=list)
    associated_subnets: list[str] = field(default_factory=list)
    is_main: bool = False
    unknown_fields: set[str] = field(default_factory=set)


@dataclass
class SecurityGroupRule:
    direction: str  # "ingress" or "egress"
    protocol: str
    from_port: int | None
    to_port: int | None
    cidr_blocks: list[str] = field(default_factory=list)
    ipv6_cidr_blocks: list[str] = field(default_factory=list)
    referenced_sg_ref: str | None = None
    self_ref: bool = False
    description: str = ""
    source_address: str = ""
    is_inline: bool = False


@dataclass
class SecurityGroup:
    address: str
    sg_id: str | None = None
    name: str | None = None
    vpc_ref: str | None = None
    rules: list[SecurityGroupRule] = field(default_factory=list)
    has_inline_ingress: bool = False
    has_inline_egress: bool = False
    has_standalone_ingress: bool = False
    has_standalone_egress: bool = False
    unknown_fields: set[str] = field(default_factory=set)


@dataclass
class NACLRule:
    rule_number: int
    direction: str  # "ingress" or "egress"
    action: str  # "allow" or "deny"
    protocol: str
    from_port: int | None
    to_port: int | None
    cidr_block: str | None = None
    ipv6_cidr_block: str | None = None
    source_address: str = ""
    is_inline: bool = False


@dataclass
class NetworkACL:
    address: str
    nacl_id: str | None = None
    vpc_ref: str | None = None
    name: str | None = None
    subnet_refs: list[str] = field(default_factory=list)
    rules: list[NACLRule] = field(default_factory=list)
    unknown_fields: set[str] = field(default_factory=set)
    is_default: bool = False


@dataclass
class InternetGateway:
    address: str
    igw_id: str | None = None
    vpc_ref: str | None = None


@dataclass
class NATGateway:
    address: str
    nat_id: str | None = None
    subnet_ref: str | None = None


@dataclass
class VPCPeering:
    address: str
    peering_id: str | None = None
    vpc_ref: str | None = None
    peer_vpc_ref: str | None = None


@dataclass
class NetworkSnapshot:
    """Complete modeled cloud network state (either 'before' or 'after' a Terraform plan)."""

    vpcs: dict[str, VPC] = field(default_factory=dict)
    subnets: dict[str, Subnet] = field(default_factory=dict)
    route_tables: dict[str, RouteTable] = field(default_factory=dict)
    security_groups: dict[str, SecurityGroup] = field(default_factory=dict)
    nacls: dict[str, NetworkACL] = field(default_factory=dict)
    internet_gateways: dict[str, InternetGateway] = field(default_factory=dict)
    nat_gateways: dict[str, NATGateway] = field(default_factory=dict)
    vpc_peerings: dict[str, VPCPeering] = field(default_factory=dict)
    external_sg_refs: set[str] = field(default_factory=set)
    unresolved_sg_rules: list[tuple[str, str]] = field(default_factory=list)  # (rule_address, direction)
    unresolved_nacl_rules: list[str] = field(default_factory=list)  # rule_address
    unresolved_routes: list[str] = field(default_factory=list)  # route_address
    unresolved_rt_associations: list[str] = field(default_factory=list)  # association_address
    unresolved_nacl_associations: list[str] = field(default_factory=list)  # association_address
    unsupported_network_resources: list[tuple[str, str]] = field(default_factory=list)  # (address, rtype)

    # Reverse lookup maps (AWS cloud ID -> canonical Terraform address)
    id_to_address: dict[str, str] = field(default_factory=dict)

    def resolve_ref(self, ref: str | None) -> str | None:
        """Resolve an AWS ID (sg-..., vpc-..., subnet-...) or Terraform address to canonical address."""
        if not ref:
            return None
        if (
            ref in self.security_groups
            or ref in self.vpcs
            or ref in self.subnets
            or ref in self.nacls
            or ref in self.route_tables
            or ref in self.internet_gateways
            or ref in self.nat_gateways
            or ref in self.vpc_peerings
        ):
            return ref
        if ref in self.id_to_address:
            return self.id_to_address[ref]
        return ref

    def resolve_security_group(self, selector: str) -> tuple[SecurityGroup | None, str | None]:
        """Resolve a Security Group selector unambiguously.

        Returns `(sg, None)` on a unique match, or `(None, reason)` if missing or ambiguous.
        Never silently picks an arbitrary match when multiple states share a name/address.
        """
        clean = selector.strip()
        if clean.startswith("sg:"):
            clean = clean[3:].strip()
        if not clean:
            return None, "Empty Security Group selector."

        if clean in self.security_groups:
            return self.security_groups[clean], None

        resolved = self.id_to_address.get(clean)
        if resolved and resolved in self.security_groups:
            return self.security_groups[resolved], None

        matches: list[SecurityGroup] = []
        seen: set[str] = set()
        for sg in sorted(self.security_groups.values(), key=lambda s: s.address):
            bare_addr = sg.address.split("::", 1)[-1]
            if (
                (sg.name and sg.name == clean)
                or bare_addr == clean
                or bare_addr.endswith(f".{clean}")
            ):
                if sg.address not in seen:
                    seen.add(sg.address)
                    matches.append(sg)

        if len(matches) == 1:
            return matches[0], None
        if len(matches) > 1:
            candidates = ", ".join(
                f"{m.address} ({m.sg_id or 'unknown-id'})" for m in matches
            )
            return None, (
                f"Ambiguous Security Group selector `{selector}` matched {len(matches)} resources: "
                f"{candidates}. Disambiguate using a specific sg-id or state-qualified address."
            )
        return None, f"Security Group `{selector}` not found in modeled snapshot."

    def find_security_group(self, selector: str) -> SecurityGroup | None:
        """Convenience wrapper returning the Security Group only when uniquely resolved."""
        sg, _ = self.resolve_security_group(selector)
        return sg

    def resolve_subnet(self, selector: str) -> tuple[Subnet | None, str | None]:
        """Resolve a Subnet selector (`subnet:<name>`, address, or subnet-id) unambiguously."""
        clean = selector.strip()
        if clean.startswith("subnet:"):
            clean = clean[7:].strip()
        if not clean:
            return None, "Empty Subnet selector."

        if clean in self.subnets:
            return self.subnets[clean], None

        resolved = self.id_to_address.get(clean)
        if resolved and resolved in self.subnets:
            return self.subnets[resolved], None

        matches: list[Subnet] = []
        seen: set[str] = set()
        for sub in sorted(self.subnets.values(), key=lambda s: s.address):
            bare_addr = sub.address.split("::", 1)[-1]
            if (
                (sub.name and sub.name == clean)
                or bare_addr == clean
                or bare_addr.endswith(f".{clean}")
            ):
                if sub.address not in seen:
                    seen.add(sub.address)
                    matches.append(sub)

        if len(matches) == 1:
            return matches[0], None
        if len(matches) > 1:
            candidates = ", ".join(f"{m.address} ({m.subnet_id or 'unknown-id'})" for m in matches)
            return None, (
                f"Ambiguous Subnet selector `{selector}` matched {len(matches)} resources: {candidates}."
            )
        return None, f"Subnet `{selector}` not found in modeled snapshot."
