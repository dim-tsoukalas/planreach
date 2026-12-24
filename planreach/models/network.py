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

    # Reverse lookup maps (AWS cloud ID -> canonical Terraform address)
    id_to_address: dict[str, str] = field(default_factory=dict)

    def resolve_ref(self, ref: str | None) -> str | None:
        """Resolve an AWS ID (sg-..., vpc-..., subnet-...) or Terraform address to canonical address."""
        if not ref:
            return None
        if ref in self.security_groups or ref in self.vpcs or ref in self.subnets or ref in self.nacls:
            return ref
        if ref in self.id_to_address:
            return self.id_to_address[ref]
        return ref

    def find_security_group(self, selector: str) -> SecurityGroup | None:
        """Resolve a security group by address, sg-id, 'sg:<name>', or exact name."""
        clean = selector.strip()
        if clean.startswith("sg:"):
            clean = clean[3:].strip()
        if clean in self.security_groups:
            return self.security_groups[clean]
        resolved = self.id_to_address.get(clean)
        if resolved and resolved in self.security_groups:
            return self.security_groups[resolved]
        for sg in self.security_groups.values():
            if sg.name and sg.name == clean:
                return sg
            if sg.address.endswith(f".{clean}"):
                return sg
        return None
