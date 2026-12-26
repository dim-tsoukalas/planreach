"""Exact mathematical packet-space interval algebra for IPv4/IPv6, ports, and protocols.

All intervals are closed integer ranges [start, end] (inclusive).
Operations (union, intersect, subtract, subset) are 100% deterministic and exact,
with zero external C/SMT solver dependencies.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Iterable

MAX_IPV4 = (1 << 32) - 1
MAX_IPV6 = (1 << 128) - 1
MAX_PORT = 65535

# Canonical protocol basis so "all" (-1) accurately covers tcp, udp, icmp, and other protocols.
CANONICAL_PROTOCOLS: tuple[str, ...] = ("tcp", "udp", "icmp", "other")

# AWS protocol numbers -> canonical names
_AWS_PROTO_NUM_MAP: dict[str, str] = {
    "-1": "all",
    "all": "all",
    "6": "tcp",
    "tcp": "tcp",
    "17": "udp",
    "udp": "udp",
    "1": "icmp",
    "icmp": "icmp",
    "58": "icmpv6",
    "icmpv6": "icmpv6",
}

VALID_QUERY_PROTOCOLS: frozenset[str] = frozenset({*_AWS_PROTO_NUM_MAP.keys(), "*"})


def validate_query_protocol(proto: str | int | None) -> tuple[str | None, str | None]:
    """Strictly validate user-supplied protocol identifiers (invariants / CLI queries).

    Returns `(normalized_protocol, None)` if valid, or `(None, error_message)` on typos like 'tpc'.
    """
    if proto is None:
        return "all", None
    raw = str(proto).strip().lower()
    if raw == "":
        return "all", None
    if raw not in VALID_QUERY_PROTOCOLS:
        return (
            None,
            f"Unsupported or misspelled protocol `{proto}` (expected one of: tcp, udp, icmp, icmpv6, all, -1, 6, 17, 1, 58).",
        )
    return normalize_protocol(raw), None


def normalize_protocol(proto: str | int | None) -> str:
    """Normalize AWS/Terraform protocol identifiers to a canonical string."""
    if proto is None:
        return "all"
    raw = str(proto).strip().lower()
    if raw in _AWS_PROTO_NUM_MAP:
        mapped = _AWS_PROTO_NUM_MAP[raw]
        return "icmp" if mapped == "icmpv6" else mapped
    if raw in ("", "*"):
        return "all"
    return f"other:{raw}"


def expand_protocols(proto: str) -> tuple[str, ...]:
    """Expand a normalized protocol into its basis protocol tuple."""
    norm = normalize_protocol(proto)
    if norm == "all":
        return CANONICAL_PROTOCOLS
    if norm in ("tcp", "udp", "icmp"):
        return (norm,)
    return ("other",)


class IntervalSet:
    """Immutable, normalized, sorted set of disjoint closed integer intervals [start, end]."""

    __slots__ = ("_intervals",)

    def __init__(self, intervals: Iterable[tuple[int, int]] = ()) -> None:
        raw = sorted((a, b) for a, b in intervals if a <= b)
        merged: list[tuple[int, int]] = []
        for start, end in raw:
            if merged and start <= merged[-1][1] + 1:
                prev_start, prev_end = merged[-1]
                merged[-1] = (prev_start, max(prev_end, end))
            else:
                merged.append((start, end))
        self._intervals: tuple[tuple[int, int], ...] = tuple(merged)

    @property
    def intervals(self) -> tuple[tuple[int, int], ...]:
        return self._intervals

    def is_empty(self) -> bool:
        return len(self._intervals) == 0

    def __bool__(self) -> bool:
        return not self.is_empty()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, IntervalSet):
            return NotImplemented
        return self._intervals == other._intervals

    def __hash__(self) -> int:
        return hash(self._intervals)

    def __repr__(self) -> str:
        return f"IntervalSet({list(self._intervals)!r})"

    def union(self, other: IntervalSet) -> IntervalSet:
        if self.is_empty():
            return other
        if other.is_empty():
            return self
        return IntervalSet((*self._intervals, *other._intervals))

    def intersect(self, other: IntervalSet) -> IntervalSet:
        if self.is_empty() or other.is_empty():
            return IntervalSet()
        out: list[tuple[int, int]] = []
        i = j = 0
        a_list, b_list = self._intervals, other._intervals
        while i < len(a_list) and j < len(b_list):
            lo = max(a_list[i][0], b_list[j][0])
            hi = min(a_list[i][1], b_list[j][1])
            if lo <= hi:
                out.append((lo, hi))
            if a_list[i][1] < b_list[j][1]:
                i += 1
            else:
                j += 1
        return IntervalSet(out)

    def subtract(self, other: IntervalSet) -> IntervalSet:
        if self.is_empty() or other.is_empty():
            return self
        out: list[tuple[int, int]] = []
        b_list = other._intervals
        j = 0
        for a_start, a_end in self._intervals:
            cur = a_start
            while j < len(b_list) and b_list[j][1] < cur:
                j += 1
            k = j
            while k < len(b_list) and b_list[k][0] <= a_end:
                b_start, b_end = b_list[k]
                if b_start > cur:
                    out.append((cur, min(a_end, b_start - 1)))
                cur = max(cur, b_end + 1)
                if cur > a_end:
                    break
                k += 1
            if cur <= a_end:
                out.append((cur, a_end))
        return IntervalSet(out)

    def is_subset(self, other: IntervalSet) -> bool:
        return self.subtract(other).is_empty()

    def contains(self, value: int) -> bool:
        for start, end in self._intervals:
            if start <= value <= end:
                return True
            if start > value:
                return False
        return False


# Non-routable / private IPv4 and IPv6 ranges excluded from public Internet exposure
_PRIVATE_NON_ROUTABLE_CIDRS: tuple[str, ...] = (
    # IPv4 private, loopback, link-local, CGNAT, unspecified, multicast, reserved
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
    # IPv6 unspecified, loopback, unique local (ULA), link-local, multicast
    "::/128",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
)


@dataclass(frozen=True)
class IPSet:
    """Exact IPv4 and/or IPv6 address set represented as normalized integer intervals."""

    ipv4: IntervalSet = IntervalSet()
    ipv6: IntervalSet = IntervalSet()

    @classmethod
    def empty(cls) -> IPSet:
        return cls()

    @classmethod
    def any_ipv4(cls) -> IPSet:
        return cls(ipv4=IntervalSet([(0, MAX_IPV4)]))

    @classmethod
    def any_ipv6(cls) -> IPSet:
        return cls(ipv6=IntervalSet([(0, MAX_IPV6)]))

    @classmethod
    def any_all(cls) -> IPSet:
        return cls(
            ipv4=IntervalSet([(0, MAX_IPV4)]),
            ipv6=IntervalSet([(0, MAX_IPV6)]),
        )

    @classmethod
    def public_ipv4(cls) -> IPSet:
        return _PUBLIC_IPV4

    @classmethod
    def public_ipv6(cls) -> IPSet:
        return _PUBLIC_IPV6

    @classmethod
    def public_internet(cls) -> IPSet:
        """All globally routable public IPv4 and IPv6 addresses (excluding private/RFC1918/ULA/etc.)."""
        return _PUBLIC_INTERNET

    @classmethod
    def from_cidr(cls, cidr: str) -> IPSet:
        raw = cidr.strip()
        if raw.lower() in ("internet", "any", "*"):
            return cls.any_all()
        net = ipaddress.ip_network(raw, strict=False)
        lo = int(net.network_address)
        hi = int(net.broadcast_address)
        if net.version == 4:
            return cls(ipv4=IntervalSet([(lo, hi)]))
        return cls(ipv6=IntervalSet([(lo, hi)]))

    @classmethod
    def from_cidrs(cls, cidrs: Iterable[str]) -> IPSet:
        v4: list[tuple[int, int]] = []
        v6: list[tuple[int, int]] = []
        for cidr in cidrs:
            parsed = cls.from_cidr(cidr)
            v4.extend(parsed.ipv4.intervals)
            v6.extend(parsed.ipv6.intervals)
        return cls(ipv4=IntervalSet(v4), ipv6=IntervalSet(v6))

    def is_empty(self) -> bool:
        return self.ipv4.is_empty() and self.ipv6.is_empty()

    def union(self, other: IPSet) -> IPSet:
        return IPSet(
            ipv4=self.ipv4.union(other.ipv4),
            ipv6=self.ipv6.union(other.ipv6),
        )

    def intersect(self, other: IPSet) -> IPSet:
        return IPSet(
            ipv4=self.ipv4.intersect(other.ipv4),
            ipv6=self.ipv6.intersect(other.ipv6),
        )

    def subtract(self, other: IPSet) -> IPSet:
        return IPSet(
            ipv4=self.ipv4.subtract(other.ipv4),
            ipv6=self.ipv6.subtract(other.ipv6),
        )

    def is_subset(self, other: IPSet) -> bool:
        return self.ipv4.is_subset(other.ipv4) and self.ipv6.is_subset(other.ipv6)

    def contains_internet(self) -> bool:
        return self.ipv4 == IntervalSet([(0, MAX_IPV4)]) or self.ipv6 == IntervalSet([(0, MAX_IPV6)])

    def has_public_internet(self) -> bool:
        """Return True if this IPSet overlaps any publicly routable IPv4 or IPv6 address."""
        return not self.intersect(_PUBLIC_INTERNET).is_empty()

    def to_cidrs(self, limit: int = 8) -> list[str]:
        """Summarize exact integer intervals back into minimal CIDR blocks."""
        out: list[str] = []
        for start, end in self.ipv4.intervals:
            nets = ipaddress.summarize_address_range(
                ipaddress.IPv4Address(start), ipaddress.IPv4Address(end)
            )
            for net in nets:
                out.append(str(net))
                if len(out) >= limit:
                    return out
        for start, end in self.ipv6.intervals:
            nets = ipaddress.summarize_address_range(
                ipaddress.IPv6Address(start), ipaddress.IPv6Address(end)
            )
            for net in nets:
                out.append(str(net))
                if len(out) >= limit:
                    return out
        return out

    def format(self, limit: int = 4) -> str:
        if self.is_empty():
            return "<empty>"
        cidrs = self.to_cidrs(limit=limit + 1)
        if len(cidrs) > limit:
            return ", ".join(cidrs[:limit]) + ", ..."
        return ", ".join(cidrs)


@dataclass(frozen=True)
class PortSet:
    """Exact TCP/UDP port interval set over [0, 65535]."""

    intervals: IntervalSet = IntervalSet()

    @classmethod
    def empty(cls) -> PortSet:
        return cls()

    @classmethod
    def all(cls) -> PortSet:
        return cls(IntervalSet([(0, MAX_PORT)]))

    @classmethod
    def ephemeral_aws(cls) -> PortSet:
        """Standard AWS NACL ephemeral return port range (1024-65535)."""
        return cls(IntervalSet([(1024, MAX_PORT)]))

    @classmethod
    def from_range(cls, from_port: int | None, to_port: int | None, protocol: str = "tcp") -> PortSet:
        """Convert Terraform/AWS from_port/to_port semantics into an exact PortSet."""
        norm_proto = normalize_protocol(protocol)
        if norm_proto in ("all", "icmp"):
            return cls.all()
        if from_port is None and to_port is None:
            return cls.all()
        fp = 0 if from_port is None else int(from_port)
        tp = MAX_PORT if to_port is None else int(to_port)
        # AWS uses (-1, -1) or (0, 0) with protocol "-1" for all ports
        if fp < 0 or tp < 0:
            return cls.all()
        lo = max(0, min(fp, tp))
        hi = min(MAX_PORT, max(fp, tp))
        return cls(IntervalSet([(lo, hi)]))

    @classmethod
    def from_spec(cls, spec: str | int | None) -> PortSet:
        """Parse human specs like '443', '80,443,8000-8080', or '*' / 'all'.

        Raises ValueError for non-numeric tokens, inverted ranges, or ports outside 0-65535.
        """
        if spec is None:
            return cls.all()
        if isinstance(spec, bool):
            raise ValueError(f"Invalid port specification `{spec}`: boolean is not a valid port.")
        raw = str(spec).strip().lower()
        if raw in ("", "*", "all", "any"):
            return cls.all()
        ranges: list[tuple[int, int]] = []
        for token in raw.split(","):
            tok = token.strip()
            if not tok:
                continue
            if "-" in tok:
                parts = tok.split("-")
                if len(parts) != 2 or not parts[0].strip() or not parts[1].strip():
                    raise ValueError(f"Invalid port range `{tok}` (expected 'start-end' within 0-{MAX_PORT}).")
                lo, hi = int(parts[0].strip()), int(parts[1].strip())
                if lo < 0 or hi < 0 or lo > MAX_PORT or hi > MAX_PORT:
                    raise ValueError(f"Port range `{tok}` out of valid bounds 0-{MAX_PORT}.")
                if lo > hi:
                    raise ValueError(f"Inverted port range `{tok}` (start > end).")
                ranges.append((lo, hi))
            else:
                p = int(tok)
                if p < 0 or p > MAX_PORT:
                    raise ValueError(f"Port `{p}` out of valid bounds 0-{MAX_PORT}.")
                ranges.append((p, p))
        if not ranges:
            raise ValueError(f"Empty port specification `{spec}`.")
        return cls(IntervalSet(ranges))

    def is_empty(self) -> bool:
        return self.intervals.is_empty()

    def is_all(self) -> bool:
        return self.intervals == IntervalSet([(0, MAX_PORT)])

    def union(self, other: PortSet) -> PortSet:
        return PortSet(self.intervals.union(other.intervals))

    def intersect(self, other: PortSet) -> PortSet:
        return PortSet(self.intervals.intersect(other.intervals))

    def subtract(self, other: PortSet) -> PortSet:
        return PortSet(self.intervals.subtract(other.intervals))

    def is_subset(self, other: PortSet) -> bool:
        return self.intervals.is_subset(other.intervals)

    def format(self) -> str:
        if self.is_empty():
            return "<none>"
        if self.is_all():
            return "0-65535 (all)"
        parts = [f"{a}" if a == b else f"{a}-{b}" for a, b in self.intervals.intervals]
        return ",".join(parts)


@dataclass(frozen=True)
class FlowRect:
    """Single canonical-protocol packet-space rectangle (protocol, IPSet, PortSet)."""

    protocol: str
    ips: IPSet
    ports: PortSet

    def is_empty(self) -> bool:
        return self.ips.is_empty() or self.ports.is_empty()

    def intersect(self, other: FlowRect) -> FlowRect | None:
        if self.protocol != other.protocol:
            return None
        ip_i = self.ips.intersect(other.ips)
        if ip_i.is_empty():
            return None
        port_i = self.ports.intersect(other.ports)
        if port_i.is_empty():
            return None
        return FlowRect(self.protocol, ip_i, port_i)

    def subtract(self, other: FlowRect) -> list[FlowRect]:
        """Exact 2-piece disjoint decomposition of self \\ other."""
        if self.protocol != other.protocol:
            return [self]
        ip_inter = self.ips.intersect(other.ips)
        port_inter = self.ports.intersect(other.ports)
        if ip_inter.is_empty() or port_inter.is_empty():
            return [self]
        pieces: list[FlowRect] = []
        ip_rem = self.ips.subtract(other.ips)
        if not ip_rem.is_empty():
            pieces.append(FlowRect(self.protocol, ip_rem, self.ports))
        port_rem = self.ports.subtract(other.ports)
        if not port_rem.is_empty():
            pieces.append(FlowRect(self.protocol, ip_inter, port_rem))
        return pieces


class FlowSpace:
    """Exact union of packet-space rectangles across canonical protocols."""

    __slots__ = ("_rects",)

    def __init__(self, rects: Iterable[FlowRect] = ()) -> None:
        cleaned = [r for r in rects if not r.is_empty()]
        self._rects: tuple[FlowRect, ...] = self._coalesce(cleaned)

    @staticmethod
    def _coalesce(rects: list[FlowRect]) -> tuple[FlowRect, ...]:
        """Merge rectangles that share identical (protocol, ips) or (protocol, ports)."""
        by_proto_ip: dict[tuple[str, IPSet], PortSet] = {}
        for r in rects:
            key = (r.protocol, r.ips)
            if key in by_proto_ip:
                by_proto_ip[key] = by_proto_ip[key].union(r.ports)
            else:
                by_proto_ip[key] = r.ports
        stage1 = [FlowRect(proto, ips, ports) for (proto, ips), ports in by_proto_ip.items()]

        by_proto_port: dict[tuple[str, PortSet], IPSet] = {}
        for r in stage1:
            key = (r.protocol, r.ports)
            if key in by_proto_port:
                by_proto_port[key] = by_proto_port[key].union(r.ips)
            else:
                by_proto_port[key] = r.ips
        result = [FlowRect(proto, ips, ports) for (proto, ports), ips in by_proto_port.items()]
        result.sort(key=lambda r: (r.protocol, r.ports.format(), r.ips.format()))
        return tuple(result)

    @classmethod
    def empty(cls) -> FlowSpace:
        return cls()

    @classmethod
    def from_rule(cls, protocol: str, ips: IPSet, ports: PortSet) -> FlowSpace:
        if ips.is_empty() or ports.is_empty():
            return cls.empty()
        protos = expand_protocols(protocol)
        rects = [
            FlowRect(
                proto,
                ips,
                PortSet.all() if proto in ("icmp", "other") else ports,
            )
            for proto in protos
        ]
        return cls(rects)

    @property
    def rects(self) -> tuple[FlowRect, ...]:
        return self._rects

    def is_empty(self) -> bool:
        return len(self._rects) == 0

    def __bool__(self) -> bool:
        return not self.is_empty()

    def union(self, other: FlowSpace) -> FlowSpace:
        if self.is_empty():
            return other
        if other.is_empty():
            return self
        # Keep union exact by adding non-overlapping remainder of other
        rem = other.subtract(self)
        return FlowSpace((*self._rects, *rem._rects))

    def intersect(self, other: FlowSpace) -> FlowSpace:
        if self.is_empty() or other.is_empty():
            return FlowSpace.empty()
        out: list[FlowRect] = []
        for a in self._rects:
            for b in other._rects:
                inter = a.intersect(b)
                if inter is not None:
                    out.append(inter)
        return FlowSpace(out)

    def subtract(self, other: FlowSpace) -> FlowSpace:
        if self.is_empty() or other.is_empty():
            return self
        current: list[FlowRect] = list(self._rects)
        for sub in other._rects:
            next_list: list[FlowRect] = []
            for rect in current:
                next_list.extend(rect.subtract(sub))
            current = next_list
            if not current:
                break
        return FlowSpace(current)

    def is_subset(self, other: FlowSpace) -> bool:
        return self.subtract(other).is_empty()

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, FlowSpace):
            return NotImplemented
        return self.is_subset(other) and other.is_subset(self)

    def format_summary(self, max_items: int = 6) -> str:
        """Render a concise human-readable summary of protocols, CIDRs, and ports."""
        if self.is_empty():
            return "<empty>"
        # Collapse identical (ips, ports) across all 4 canonical protocols back to "all"
        by_ip_port: dict[tuple[IPSet, PortSet], set[str]] = {}
        for r in self._rects:
            by_ip_port.setdefault((r.ips, r.ports), set()).add(r.protocol)

        items: list[str] = []
        for (ips, ports), protos in by_ip_port.items():
            if protos == set(CANONICAL_PROTOCOLS) and ports.is_all():
                proto_str = "all"
                port_str = "all"
            else:
                proto_str = "/".join(sorted(protos))
                port_str = ports.format()
            items.append(f"{proto_str}:{port_str} ({ips.format(limit=2)})")

        if len(items) > max_items:
            return "; ".join(items[:max_items]) + f"; +{len(items) - max_items} more"
        return "; ".join(items)


# Precomputed exact public-internet IP sets (initialized once at import time)
_PRIVATE_IPSET = IPSet.from_cidrs(_PRIVATE_NON_ROUTABLE_CIDRS)
_PUBLIC_IPV4 = IPSet.any_ipv4().subtract(_PRIVATE_IPSET)
_PUBLIC_IPV6 = IPSet.any_ipv6().subtract(_PRIVATE_IPSET)
_PUBLIC_INTERNET = IPSet.any_all().subtract(_PRIVATE_IPSET)
