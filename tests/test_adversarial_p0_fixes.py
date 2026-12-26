"""Adversarial regression tests for all P0 correctness fixes (v0.1.1).

Covers:
  1. Missing / misspelled Security Groups fail closed with UNKNOWN (never silently pass).
  2. Dual-stack IPv6 (::/0) Internet exposure detected by `from: internet`.
  3. Equivalent split IPv4 CIDRs (0.0.0.0/1 + 128.0.0.0/1) & partial public CIDRs detected.
  4. Multi-state plan merging is strictly order-independent with zero address overwrites.
  5. End-to-end Subnet + Route Table (IGW vs. NAT longest-prefix) + Associated NACL enforcement.
"""

from __future__ import annotations

import unittest
from typing import Any

from planreach.engine.analyzer import analyze_plan_dicts


def _sg_plan(sg_id: str, sg_name: str, rules: list[dict[str, Any]], addr: str = "aws_security_group.db") -> dict[str, Any]:
    resources: list[dict[str, Any]] = [
        {
            "address": addr,
            "type": "aws_security_group",
            "values": {"id": sg_id, "name": sg_name, "ingress": [], "egress": []},
        }
    ]
    for i, r in enumerate(rules):
        vals = {"security_group_id": sg_id, **r}
        resources.append(
            {
                "address": f"aws_vpc_security_group_ingress_rule.r{i}",
                "type": "aws_vpc_security_group_ingress_rule",
                "values": vals,
            }
        )
    return {
        "format_version": "1.2",
        "prior_state": {"values": {"root_module": {"resources": []}}},
        "planned_values": {"root_module": {"resources": resources}},
    }


class TestAdversarialP0Fixes(unittest.TestCase):
    def test_p0_1_missing_sg_typo_fails_closed_as_unknown(self) -> None:
        plan = _sg_plan("sg-001", "prod-db", [])
        invariants = [
            {
                "name": "Database isolation (with typo)",
                "assert": "unreachable",
                "from": "internet",
                "to": "sg:typo",
                "protocol": "tcp",
                "ports": "5432",
                "severity": "critical",
            }
        ]
        report = analyze_plan_dicts([plan], invariants=invariants)
        self.assertTrue(report.has_blocking_failures)
        self.assertEqual(len(report.invariant_results), 1)
        res = report.invariant_results[0]
        self.assertFalse(res.passed)
        self.assertEqual(res.status, "unknown")
        self.assertIn("not found", res.detail.lower())

    def test_p0_2_ipv6_internet_exposure_caught_by_generic_internet(self) -> None:
        plan = _sg_plan(
            "sg-v6db",
            "db-v6",
            [{"ip_protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidr_ipv6": "::/0"}],
        )
        invariants = [
            {
                "name": "Dual-stack DB isolation",
                "assert": "unreachable",
                "from": "internet",
                "to": "sg:db-v6",
                "protocol": "tcp",
                "ports": "5432",
                "severity": "critical",
            }
        ]
        report = analyze_plan_dicts([plan], invariants=invariants)
        self.assertTrue(report.has_blocking_failures)
        self.assertFalse(report.invariant_results[0].passed)
        self.assertEqual(report.invariant_results[0].status, "failed")
        self.assertIn("SG_SENSITIVE_PUBLIC_EXPOSURE", {f.code for f in report.findings})
        self.assertTrue(
            any(c.change_type == "OPENED" and "Internet" in c.source for c in report.connectivity_changes)
        )

    def test_p0_3_split_equivalent_cidrs_and_partial_public_caught_while_private_passes(self) -> None:
        # Split 0.0.0.0/1 + 128.0.0.0/1 covers all IPv4 across two separate rules
        split_plan = _sg_plan(
            "sg-split",
            "db-split",
            [
                {"ip_protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidr_ipv4": "0.0.0.0/1"},
                {"ip_protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidr_ipv4": "128.0.0.0/1"},
            ],
        )
        inv = [
            {
                "name": "Split CIDR DB isolation",
                "assert": "unreachable",
                "from": "internet",
                "to": "sg:db-split",
                "protocol": "tcp",
                "ports": "5432",
                "severity": "critical",
            }
        ]
        rep = analyze_plan_dicts([split_plan], invariants=inv)
        self.assertTrue(rep.has_blocking_failures)
        self.assertFalse(rep.invariant_results[0].passed)
        self.assertIn("SG_SENSITIVE_PUBLIC_EXPOSURE", {f.code for f in rep.findings})

        # Partial public IP (8.8.8.8/32) also violates Internet isolation
        partial_pub = _sg_plan(
            "sg-pub1",
            "db-pub1",
            [{"ip_protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidr_ipv4": "8.8.8.8/32"}],
        )
        rep_pub = analyze_plan_dicts(
            [partial_pub],
            invariants=[{**inv[0], "to": "sg:db-pub1"}],
        )
        self.assertFalse(rep_pub.invariant_results[0].passed)

        # Private RFC1918 + IPv6 ULA MUST pass Internet isolation
        priv_plan = _sg_plan(
            "sg-priv",
            "db-priv",
            [
                {"ip_protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidr_ipv4": "10.0.0.0/8"},
                {"ip_protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidr_ipv6": "fc00::/7"},
            ],
        )
        rep_priv = analyze_plan_dicts(
            [priv_plan],
            invariants=[{**inv[0], "to": "sg:db-priv"}],
        )
        self.assertFalse(rep_priv.has_blocking_failures)
        self.assertTrue(rep_priv.invariant_results[0].passed)

    def test_p0_4_multi_state_collision_is_strictly_order_independent(self) -> None:
        # Two separate states both define `aws_security_group.db` named `db` with different SG IDs
        plan_a = _sg_plan("sg-aaa", "db", [], addr="aws_security_group.db")
        plan_b = _sg_plan(
            "sg-bbb",
            "db",
            [{"ip_protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidr_ipv4": "0.0.0.0/0"}],
            addr="aws_security_group.db",
        )
        invariants = [
            {
                "name": "Ambiguous bare name",
                "assert": "unreachable",
                "from": "internet",
                "to": "sg:db",
                "protocol": "tcp",
                "ports": "5432",
                "severity": "critical",
            },
            {
                "name": "Plan A isolated DB by ID",
                "assert": "unreachable",
                "from": "internet",
                "to": "sg:sg-aaa",
                "protocol": "tcp",
                "ports": "5432",
                "severity": "critical",
            },
            {
                "name": "Plan B exposed DB by ID",
                "assert": "unreachable",
                "from": "internet",
                "to": "sg:sg-bbb",
                "protocol": "tcp",
                "ports": "5432",
                "severity": "critical",
            },
        ]

        rep_ab = analyze_plan_dicts([plan_a, plan_b], invariants=invariants)
        rep_ba = analyze_plan_dicts([plan_b, plan_a], invariants=invariants)

        # Outcomes must be identical regardless of input order!
        self.assertEqual(
            [(r.name, r.passed, r.status) for r in rep_ab.invariant_results],
            [(r.name, r.passed, r.status) for r in rep_ba.invariant_results],
        )
        # Bare ambiguous name fails closed as UNKNOWN
        self.assertEqual(rep_ab.invariant_results[0].status, "unknown")
        self.assertFalse(rep_ab.invariant_results[0].passed)
        # sg-aaa passes, sg-bbb fails
        self.assertTrue(rep_ab.invariant_results[1].passed)
        self.assertFalse(rep_ab.invariant_results[2].passed)
        self.assertEqual(rep_ab.invariant_results[2].status, "failed")
        # Findings and connectivity changes also match identically
        self.assertEqual(
            [f.code for f in rep_ab.sorted_findings()],
            [f.code for f in rep_ba.sorted_findings()],
        )

    def test_p0_5_subnet_route_table_and_nacl_end_to_end_reachability(self) -> None:
        """Private subnet routed via NAT blocks inbound Internet; public subnet via IGW respects NACL."""
        plan = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_vpc.main",
                            "type": "aws_vpc",
                            "values": {"id": "vpc-1", "cidr_block": "10.0.0.0/16"},
                        },
                        {
                            "address": "aws_subnet.pub",
                            "type": "aws_subnet",
                            "values": {"id": "subnet-pub", "vpc_id": "vpc-1", "cidr_block": "10.0.1.0/24", "tags": {"Name": "public-a"}},
                        },
                        {
                            "address": "aws_subnet.priv",
                            "type": "aws_subnet",
                            "values": {"id": "subnet-priv", "vpc_id": "vpc-1", "cidr_block": "10.0.2.0/24", "tags": {"Name": "private-a"}},
                        },
                        {
                            "address": "aws_route_table.pub_rt",
                            "type": "aws_route_table",
                            "values": {
                                "id": "rtb-pub",
                                "vpc_id": "vpc-1",
                                "route": [{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-1"}],
                            },
                        },
                        {
                            "address": "aws_route_table.priv_rt",
                            "type": "aws_route_table",
                            "values": {
                                "id": "rtb-priv",
                                "vpc_id": "vpc-1",
                                "route": [{"cidr_block": "0.0.0.0/0", "nat_gateway_id": "nat-1"}],
                            },
                        },
                        {
                            "address": "aws_route_table_association.pub_assoc",
                            "type": "aws_route_table_association",
                            "values": {"route_table_id": "rtb-pub", "subnet_id": "subnet-pub"},
                        },
                        {
                            "address": "aws_route_table_association.priv_assoc",
                            "type": "aws_route_table_association",
                            "values": {"route_table_id": "rtb-priv", "subnet_id": "subnet-priv"},
                        },
                        {
                            "address": "aws_network_acl.pub_nacl",
                            "type": "aws_network_acl",
                            "values": {
                                "id": "acl-pub",
                                "vpc_id": "vpc-1",
                                "subnet_ids": ["subnet-pub"],
                                "ingress": [
                                    {"rule_no": 100, "protocol": "tcp", "action": "allow", "cidr_block": "0.0.0.0/0", "from_port": 443, "to_port": 443},
                                    {"rule_no": 110, "protocol": "tcp", "action": "deny", "cidr_block": "0.0.0.0/0", "from_port": 22, "to_port": 22},
                                ],
                                "egress": [
                                    {"rule_no": 100, "protocol": "tcp", "action": "allow", "cidr_block": "0.0.0.0/0", "from_port": 1024, "to_port": 65535},
                                ],
                            },
                        },
                    ]
                }
            },
        }
        invariants = [
            {
                "name": "Private subnet unreachable from Internet (NAT only)",
                "assert": "unreachable",
                "from": "internet",
                "to": "subnet:private-a",
                "protocol": "tcp",
                "ports": "443",
                "severity": "critical",
            },
            {
                "name": "Public subnet reachable on 443 (IGW + NACL allow + return ports)",
                "assert": "reachable",
                "from": "internet",
                "to": "subnet:public-a",
                "protocol": "tcp",
                "ports": "443",
                "severity": "critical",
            },
            {
                "name": "Public subnet blocks SSH 22 via NACL",
                "assert": "unreachable",
                "from": "internet",
                "to": "subnet:public-a",
                "protocol": "tcp",
                "ports": "22",
                "severity": "critical",
            },
        ]
        report = analyze_plan_dicts([plan], invariants=invariants)
        self.assertFalse(report.has_blocking_failures)
        self.assertTrue(all(r.passed for r in report.invariant_results))
        # Connectivity diff should report Internet -> subnet:public-a on tcp/443 (NOT private-a)
        sub_edges = [c for c in report.connectivity_changes if "subnet:" in c.destination]
        self.assertEqual(len(sub_edges), 1)
        self.assertIn("public-a", sub_edges[0].destination)
        self.assertEqual(sub_edges[0].ports, "443")

    def test_p0_6_terraform_after_unknown_ingress_fails_closed(self) -> None:
        """Terraform after_unknown on SG ingress or standalone rule CIDR must return UNKNOWN and fail CI."""
        # Case A: Inline SG ingress marked unknown until apply
        plan_inline_unknown = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_security_group.dyn_db",
                            "type": "aws_security_group",
                            "values": {"id": "sg-dyn1", "name": "dyn-db", "ingress": [], "egress": []},
                        }
                    ]
                }
            },
            "resource_changes": [
                {
                    "address": "aws_security_group.dyn_db",
                    "type": "aws_security_group",
                    "change": {
                        "actions": ["create"],
                        "before": None,
                        "after": {"name": "dyn-db"},
                        "after_unknown": {"id": True, "ingress": True},
                    },
                }
            ],
        }
        inv = [
            {
                "name": "Dynamic DB isolation",
                "assert": "unreachable",
                "from": "internet",
                "to": "sg:dyn-db",
                "protocol": "tcp",
                "ports": "5432",
                "severity": "critical",
            }
        ]
        rep_a = analyze_plan_dicts([plan_inline_unknown], invariants=inv)
        self.assertTrue(rep_a.has_blocking_failures)
        self.assertFalse(rep_a.invariant_results[0].passed)
        self.assertEqual(rep_a.invariant_results[0].status, "unknown")
        self.assertIn("TERRAFORM_UNKNOWN_NETWORK_ATTRIBUTE", {f.code for f in rep_a.findings})

        # Case B: Standalone rule with unknown cidr_ipv4
        plan_rule_unknown = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_security_group.dyn_db",
                            "type": "aws_security_group",
                            "values": {"id": "sg-dyn2", "name": "dyn-db", "ingress": [], "egress": []},
                        },
                        {
                            "address": "aws_vpc_security_group_ingress_rule.dyn_cidr",
                            "type": "aws_vpc_security_group_ingress_rule",
                            "values": {
                                "security_group_id": "sg-dyn2",
                                "ip_protocol": "tcp",
                                "from_port": 5432,
                                "to_port": 5432,
                                "cidr_ipv4": None,
                            },
                        },
                    ]
                }
            },
            "resource_changes": [
                {
                    "address": "aws_vpc_security_group_ingress_rule.dyn_cidr",
                    "type": "aws_vpc_security_group_ingress_rule",
                    "change": {
                        "actions": ["create"],
                        "before": None,
                        "after": {"security_group_id": "sg-dyn2"},
                        "after_unknown": {"cidr_ipv4": True},
                    },
                }
            ],
        }
        rep_b = analyze_plan_dicts([plan_rule_unknown], invariants=inv)
        self.assertTrue(rep_b.has_blocking_failures)
        self.assertFalse(rep_b.invariant_results[0].passed)
        self.assertEqual(rep_b.invariant_results[0].status, "unknown")

    def test_p0_7_missing_route_table_returns_unknown_not_unreachable(self) -> None:
        """Subnet without explicit route table or modeled VPC main RT inherits unknown routing -> UNKNOWN."""
        plan = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_vpc.main",
                            "type": "aws_vpc",
                            "values": {"id": "vpc-1", "cidr_block": "10.0.0.0/16"},
                        },
                        {
                            "address": "aws_subnet.orphan",
                            "type": "aws_subnet",
                            "values": {"id": "subnet-orphan", "vpc_id": "vpc-1", "cidr_block": "10.0.3.0/24", "tags": {"Name": "orphan-a"}},
                        },
                    ]
                }
            },
        }
        invariants = [
            {
                "name": "Orphan subnet unreachable from Internet",
                "assert": "unreachable",
                "from": "internet",
                "to": "subnet:orphan-a",
                "protocol": "tcp",
                "ports": "443",
                "severity": "critical",
            }
        ]
        report = analyze_plan_dicts([plan], invariants=invariants)
        self.assertTrue(report.has_blocking_failures)
        self.assertFalse(report.invariant_results[0].passed)
        self.assertEqual(report.invariant_results[0].status, "unknown")

    def test_p0_8_split_igw_routes_detected_via_interval_coverage(self) -> None:
        """Split 0.0.0.0/1 + 128.0.0.0/1 -> IGW covers all public IPv4 and fails isolation."""
        plan = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_vpc.main",
                            "type": "aws_vpc",
                            "values": {"id": "vpc-1", "cidr_block": "10.0.0.0/16"},
                        },
                        {
                            "address": "aws_subnet.split_pub",
                            "type": "aws_subnet",
                            "values": {"id": "subnet-sp", "vpc_id": "vpc-1", "cidr_block": "10.0.1.0/24", "tags": {"Name": "split-pub"}},
                        },
                        {
                            "address": "aws_route_table.split_rt",
                            "type": "aws_route_table",
                            "values": {
                                "id": "rtb-sp",
                                "vpc_id": "vpc-1",
                                "route": [
                                    {"cidr_block": "0.0.0.0/1", "gateway_id": "igw-1"},
                                    {"cidr_block": "128.0.0.0/1", "gateway_id": "igw-1"},
                                ],
                            },
                        },
                        {
                            "address": "aws_route_table_association.sp_assoc",
                            "type": "aws_route_table_association",
                            "values": {"route_table_id": "rtb-sp", "subnet_id": "subnet-sp"},
                        },
                    ]
                }
            },
        }
        invariants = [
            {
                "name": "Split-route subnet isolated from Internet",
                "assert": "unreachable",
                "from": "internet",
                "to": "subnet:split-pub",
                "protocol": "tcp",
                "ports": "443",
                "severity": "critical",
            }
        ]
        report = analyze_plan_dicts([plan], invariants=invariants)
        self.assertTrue(report.has_blocking_failures)
        self.assertFalse(report.invariant_results[0].passed)
        self.assertEqual(report.invariant_results[0].status, "failed")

    def test_p1_9_empty_custom_nacl_enforces_implicit_deny(self) -> None:
        """An explicitly associated custom NACL with zero rules denies all traffic in AWS."""
        plan = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_vpc.main",
                            "type": "aws_vpc",
                            "values": {"id": "vpc-1", "cidr_block": "10.0.0.0/16"},
                        },
                        {
                            "address": "aws_subnet.locked",
                            "type": "aws_subnet",
                            "values": {"id": "subnet-locked", "vpc_id": "vpc-1", "cidr_block": "10.0.4.0/24", "tags": {"Name": "locked-a"}},
                        },
                        {
                            "address": "aws_route_table.pub_rt",
                            "type": "aws_route_table",
                            "values": {
                                "id": "rtb-pub",
                                "vpc_id": "vpc-1",
                                "route": [{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-1"}],
                            },
                        },
                        {
                            "address": "aws_route_table_association.locked_assoc",
                            "type": "aws_route_table_association",
                            "values": {"route_table_id": "rtb-pub", "subnet_id": "subnet-locked"},
                        },
                        {
                            "address": "aws_network_acl.empty_custom",
                            "type": "aws_network_acl",
                            "values": {
                                "id": "acl-empty",
                                "vpc_id": "vpc-1",
                                "subnet_ids": ["subnet-locked"],
                                "ingress": [],
                                "egress": [],
                            },
                        },
                    ]
                }
            },
        }
        invariants = [
            {
                "name": "Empty custom NACL blocks Internet",
                "assert": "unreachable",
                "from": "internet",
                "to": "subnet:locked-a",
                "protocol": "tcp",
                "ports": "443",
                "severity": "critical",
            }
        ]
        report = analyze_plan_dicts([plan], invariants=invariants)
        self.assertFalse(report.has_blocking_failures)
        self.assertTrue(report.invariant_results[0].passed)
        self.assertEqual(report.invariant_results[0].status, "passed")
        # Must NOT emit Internet -> subnet:locked-a as an opened path!
        self.assertFalse(any("locked-a" in c.destination for c in report.connectivity_changes))

    def test_p0_10_contradictory_multi_port_nacl_reachability(self) -> None:
        """Source NACL allows TCP 80; Destination NACL allows TCP 443 -> TCP 80,443 MUST be BLOCKED."""
        plan = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {"address": "aws_vpc.main", "type": "aws_vpc", "values": {"id": "vpc-1", "cidr_block": "10.0.0.0/16"}},
                        {"address": "aws_subnet.src", "type": "aws_subnet", "values": {"id": "subnet-src", "vpc_id": "vpc-1", "cidr_block": "10.0.1.0/24", "tags": {"Name": "src-sub"}}},
                        {"address": "aws_subnet.dst", "type": "aws_subnet", "values": {"id": "subnet-dst", "vpc_id": "vpc-1", "cidr_block": "10.0.2.0/24", "tags": {"Name": "dst-sub"}}},
                        {
                            "address": "aws_network_acl.src_nacl",
                            "type": "aws_network_acl",
                            "values": {
                                "id": "acl-src",
                                "vpc_id": "vpc-1",
                                "subnet_ids": ["subnet-src"],
                                "egress": [{"rule_no": 100, "protocol": "tcp", "action": "allow", "cidr_block": "10.0.2.0/24", "from_port": 80, "to_port": 80}],
                                "ingress": [{"rule_no": 100, "protocol": "tcp", "action": "allow", "cidr_block": "10.0.2.0/24", "from_port": 1024, "to_port": 65535}],
                            },
                        },
                        {
                            "address": "aws_network_acl.dst_nacl",
                            "type": "aws_network_acl",
                            "values": {
                                "id": "acl-dst",
                                "vpc_id": "vpc-1",
                                "subnet_ids": ["subnet-dst"],
                                "ingress": [{"rule_no": 100, "protocol": "tcp", "action": "allow", "cidr_block": "10.0.1.0/24", "from_port": 443, "to_port": 443}],
                                "egress": [{"rule_no": 100, "protocol": "tcp", "action": "allow", "cidr_block": "10.0.1.0/24", "from_port": 1024, "to_port": 65535}],
                            },
                        },
                    ]
                }
            },
        }
        invariants = [
            {"name": "Port 80 blocked", "assert": "unreachable", "from": "subnet:src-sub", "to": "subnet:dst-sub", "protocol": "tcp", "ports": "80"},
            {"name": "Port 443 blocked", "assert": "unreachable", "from": "subnet:src-sub", "to": "subnet:dst-sub", "protocol": "tcp", "ports": "443"},
            {"name": "Combined 80,443 MUST also be blocked", "assert": "unreachable", "from": "subnet:src-sub", "to": "subnet:dst-sub", "protocol": "tcp", "ports": "80,443"},
        ]
        report = analyze_plan_dicts([plan], invariants=invariants)
        self.assertFalse(report.has_blocking_failures)
        self.assertTrue(all(r.passed for r in report.invariant_results))

    def test_p0_11_sg_to_sg_ipv4_ipv6_family_mismatch(self) -> None:
        """Client egress ::/0:5432 vs DB ingress 0.0.0.0/0:5432 have no common IP family -> BLOCKED."""
        plan = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {"address": "aws_security_group.client", "type": "aws_security_group", "values": {"id": "sg-cli", "name": "client", "ingress": [], "egress": []}},
                        {"address": "aws_security_group.db_v4", "type": "aws_security_group", "values": {"id": "sg-db4", "name": "db-v4", "ingress": [], "egress": []}},
                        {"address": "aws_security_group.db_v6", "type": "aws_security_group", "values": {"id": "sg-db6", "name": "db-v6", "ingress": [], "egress": []}},
                        {
                            "address": "aws_vpc_security_group_egress_rule.client_v6_only",
                            "type": "aws_vpc_security_group_egress_rule",
                            "values": {"security_group_id": "sg-cli", "ip_protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidr_ipv6": "::/0"},
                        },
                        {
                            "address": "aws_vpc_security_group_ingress_rule.db4_v4_only",
                            "type": "aws_vpc_security_group_ingress_rule",
                            "values": {"security_group_id": "sg-db4", "ip_protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidr_ipv4": "0.0.0.0/0"},
                        },
                        {
                            "address": "aws_vpc_security_group_ingress_rule.db6_v6_only",
                            "type": "aws_vpc_security_group_ingress_rule",
                            "values": {"security_group_id": "sg-db6", "ip_protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidr_ipv6": "::/0"},
                        },
                    ]
                }
            },
        }
        invariants = [
            {"name": "IPv6 egress cannot reach IPv4-only ingress", "assert": "unreachable", "from": "sg:client", "to": "sg:db-v4", "protocol": "tcp", "ports": "5432"},
            {"name": "IPv6 egress reaches IPv6 ingress", "assert": "reachable", "from": "sg:client", "to": "sg:db-v6", "protocol": "tcp", "ports": "5432"},
        ]
        report = analyze_plan_dicts([plan], invariants=invariants)
        self.assertFalse(report.has_blocking_failures)
        self.assertTrue(all(r.passed for r in report.invariant_results))

    def test_p1_12_unknown_future_connectivity_emits_indeterminate_not_removed(self) -> None:
        """Existing public 5432 becoming after_unknown MUST emit INDETERMINATE (never REMOVED) and HIGH finding."""
        plan = {
            "format_version": "1.2",
            "prior_state": {
                "values": {
                    "root_module": {
                        "resources": [
                            {
                                "address": "aws_security_group.prod_db",
                                "type": "aws_security_group",
                                "values": {
                                    "id": "sg-db",
                                    "name": "prod-db",
                                    "ingress": [{"protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidr_blocks": ["0.0.0.0/0"]}],
                                    "egress": [],
                                },
                            }
                        ]
                    }
                }
            },
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_security_group.prod_db",
                            "type": "aws_security_group",
                            "values": {"id": "sg-db", "name": "prod-db", "ingress": [], "egress": []},
                        }
                    ]
                }
            },
            "resource_changes": [
                {
                    "address": "aws_security_group.prod_db",
                    "type": "aws_security_group",
                    "change": {
                        "actions": ["update"],
                        "before": {"name": "prod-db"},
                        "after": {"name": "prod-db"},
                        "after_unknown": {"ingress": True},
                    },
                }
            ],
        }
        report = analyze_plan_dicts([plan])
        change_types = {c.change_type for c in report.connectivity_changes}
        self.assertIn("INDETERMINATE", change_types)
        self.assertNotIn("REMOVED", change_types)
        self.assertEqual(report.stats["removed_paths"], 0)
        self.assertGreaterEqual(report.stats["indeterminate_paths"], 1)
        self.assertTrue(
            any(c.change_type == "INDETERMINATE" and "Internet" in c.source for c in report.connectivity_changes)
        )
        # Finding must be HIGH so `planreach diff --fail-on-high` fails even without invariants
        unknown_findings = [f for f in report.findings if f.code == "TERRAFORM_UNKNOWN_NETWORK_ATTRIBUTE"]
        self.assertTrue(len(unknown_findings) == 1)
        self.assertEqual(unknown_findings[0].severity.value, "high")

    def test_property_disjunction_over_ports(self) -> None:
        """Algebraic property: R(A, B, P1 U P2) == R(A, B, P1) v R(A, B, P2) across NACL port pairs."""
        from planreach.engine.nacl_conflicts import analyze_all_nacls
        from planreach.engine.reachability import check_path_reachability
        from planreach.parsers.terraform_aws import parse_plan_dicts

        port_configs = [
            (80, 80, 443, 443),      # disjoint
            (80, 90, 85, 95),        # overlapping
            (8000, 8080, 9000, 9090),  # disjoint ranges
            (443, 443, 443, 443),    # identical
        ]
        probe_pairs = [("80", "443"), ("80", "85"), ("8080", "9000"), ("22", "443")]

        for s_lo, s_hi, d_lo, d_hi in port_configs:
            plan = {
                "format_version": "1.2",
                "prior_state": {"values": {"root_module": {"resources": []}}},
                "planned_values": {
                    "root_module": {
                        "resources": [
                            {"address": "aws_vpc.v", "type": "aws_vpc", "values": {"id": "vpc-1", "cidr_block": "10.0.0.0/16"}},
                            {"address": "aws_subnet.a", "type": "aws_subnet", "values": {"id": "sub-a", "vpc_id": "vpc-1", "cidr_block": "10.0.1.0/24", "tags": {"Name": "sub-a"}}},
                            {"address": "aws_subnet.b", "type": "aws_subnet", "values": {"id": "sub-b", "vpc_id": "vpc-1", "cidr_block": "10.0.2.0/24", "tags": {"Name": "sub-b"}}},
                            {
                                "address": "aws_network_acl.na",
                                "type": "aws_network_acl",
                                "values": {
                                    "id": "acl-a", "vpc_id": "vpc-1", "subnet_ids": ["sub-a"],
                                    "egress": [{"rule_no": 100, "protocol": "tcp", "action": "allow", "cidr_block": "10.0.2.0/24", "from_port": s_lo, "to_port": s_hi}],
                                    "ingress": [{"rule_no": 100, "protocol": "tcp", "action": "allow", "cidr_block": "10.0.2.0/24", "from_port": 1024, "to_port": 65535}],
                                },
                            },
                            {
                                "address": "aws_network_acl.nb",
                                "type": "aws_network_acl",
                                "values": {
                                    "id": "acl-b", "vpc_id": "vpc-1", "subnet_ids": ["sub-b"],
                                    "ingress": [{"rule_no": 100, "protocol": "tcp", "action": "allow", "cidr_block": "10.0.1.0/24", "from_port": d_lo, "to_port": d_hi}],
                                    "egress": [{"rule_no": 100, "protocol": "tcp", "action": "allow", "cidr_block": "10.0.1.0/24", "from_port": 1024, "to_port": 65535}],
                                },
                            },
                        ]
                    }
                },
            }
            parsed = parse_plan_dicts([plan])
            nacls, _ = analyze_all_nacls(parsed.after)
            for p1, p2 in probe_pairs:
                r1 = check_path_reachability(parsed.after, nacls, "subnet:sub-a", "subnet:sub-b", "tcp", p1).reachable
                r2 = check_path_reachability(parsed.after, nacls, "subnet:sub-a", "subnet:sub-b", "tcp", p2).reachable
                r_union = check_path_reachability(parsed.after, nacls, "subnet:sub-a", "subnet:sub-b", "tcp", f"{p1},{p2}").reachable
                self.assertEqual(r_union, r1 or r2, f"Disjunction failed for ({s_lo}-{s_hi}, {d_lo}-{d_hi}) probes {p1},{p2}")

    def test_p0_13_incompatible_ephemeral_return_ports_blocked(self) -> None:
        """Forward TCP 443 allowed on both sides, but return ephemeral ranges 40000-40999 vs 50000-50999 are disjoint -> BLOCKED."""
        plan = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {"address": "aws_vpc.main", "type": "aws_vpc", "values": {"id": "vpc-1", "cidr_block": "10.0.0.0/16"}},
                        {"address": "aws_subnet.priv", "type": "aws_subnet", "values": {"id": "sub-priv", "vpc_id": "vpc-1", "cidr_block": "10.0.1.0/24", "tags": {"Name": "private-a"}}},
                        {"address": "aws_subnet.pub", "type": "aws_subnet", "values": {"id": "sub-pub", "vpc_id": "vpc-1", "cidr_block": "10.0.2.0/24", "tags": {"Name": "public-a"}}},
                        {
                            "address": "aws_network_acl.priv_nacl",
                            "type": "aws_network_acl",
                            "values": {
                                "id": "acl-priv",
                                "vpc_id": "vpc-1",
                                "subnet_ids": ["sub-priv"],
                                "egress": [{"rule_no": 100, "protocol": "tcp", "action": "allow", "cidr_block": "10.0.2.0/24", "from_port": 443, "to_port": 443}],
                                "ingress": [{"rule_no": 100, "protocol": "tcp", "action": "allow", "cidr_block": "10.0.2.0/24", "from_port": 40000, "to_port": 40999}],
                            },
                        },
                        {
                            "address": "aws_network_acl.pub_nacl",
                            "type": "aws_network_acl",
                            "values": {
                                "id": "acl-pub",
                                "vpc_id": "vpc-1",
                                "subnet_ids": ["sub-pub"],
                                "ingress": [{"rule_no": 100, "protocol": "tcp", "action": "allow", "cidr_block": "10.0.1.0/24", "from_port": 443, "to_port": 443}],
                                "egress": [{"rule_no": 100, "protocol": "tcp", "action": "allow", "cidr_block": "10.0.1.0/24", "from_port": 50000, "to_port": 50999}],
                            },
                        },
                    ]
                }
            },
        }
        invariants = [
            {
                "name": "Disjoint ephemeral return ports block TCP 443",
                "assert": "unreachable",
                "from": "subnet:private-a",
                "to": "subnet:public-a",
                "protocol": "tcp",
                "ports": "443",
                "severity": "critical",
            }
        ]
        report = analyze_plan_dicts([plan], invariants=invariants)
        self.assertFalse(report.has_blocking_failures)
        self.assertTrue(report.invariant_results[0].passed)
        self.assertIn("ephemeral return port", report.invariant_results[0].detail.lower())

    def test_p0_14_protocol_typo_fails_closed_as_unknown(self) -> None:
        """A typo like `protocol: tpc` must never silently pass an unreachable invariant."""
        plan = _sg_plan(
            "sg-app",
            "prod-app",
            [{"ip_protocol": "tcp", "from_port": 8443, "to_port": 8443, "cidr_ipv4": "0.0.0.0/0"}],
        )
        invariants = [
            {
                "name": "Typo protocol invariant",
                "assert": "unreachable",
                "from": "internet",
                "to": "sg:prod-app",
                "protocol": "tpc",
                "ports": "8443",
                "severity": "critical",
            }
        ]
        report = analyze_plan_dicts([plan], invariants=invariants)
        self.assertTrue(report.has_blocking_failures)
        self.assertFalse(report.invariant_results[0].passed)
        self.assertEqual(report.invariant_results[0].status, "unknown")
        self.assertIn("tpc", report.invariant_results[0].detail.lower())

    def test_p0_15_empty_json_plan_rejected_with_error_and_exit_code_4(self) -> None:
        """An empty `{}` JSON file must fail validation and exit with distinct code 4 in CLI."""
        import tempfile
        from pathlib import Path
        from planreach.cli import main as cli_main
        from planreach.parsers.terraform_aws import InvalidTerraformPlanError

        with self.assertRaises(InvalidTerraformPlanError):
            analyze_plan_dicts([{}])

        with tempfile.TemporaryDirectory() as tmpdir:
            empty_plan = Path(tmpdir) / "empty.json"
            empty_plan.write_text("{}", encoding="utf-8")
            rc = cli_main(["diff", str(empty_plan), "--fail-on-high"])
            self.assertEqual(rc, 4)

    def test_p1_16_restricted_outbound_cidr_returns_unknown_without_workload_bindings(self) -> None:
        """SG-A egress 443 to 192.0.2.1/32 -> SG-B ingress 443 from 0.0.0.0/0 must return UNKNOWN (not REACHABLE)."""
        plan = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {"address": "aws_security_group.a", "type": "aws_security_group", "values": {"id": "sg-a", "name": "sg-a", "ingress": [], "egress": []}},
                        {"address": "aws_security_group.b", "type": "aws_security_group", "values": {"id": "sg-b", "name": "sg-b", "ingress": [], "egress": []}},
                        {
                            "address": "aws_vpc_security_group_egress_rule.a_out",
                            "type": "aws_vpc_security_group_egress_rule",
                            "values": {"security_group_id": "sg-a", "ip_protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_ipv4": "192.0.2.1/32"},
                        },
                        {
                            "address": "aws_vpc_security_group_ingress_rule.b_in",
                            "type": "aws_vpc_security_group_ingress_rule",
                            "values": {"security_group_id": "sg-b", "ip_protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_ipv4": "0.0.0.0/0"},
                        },
                    ]
                }
            },
        }
        invariants = [
            {
                "name": "SG-A reaches SG-B on 443",
                "assert": "reachable",
                "from": "sg:sg-a",
                "to": "sg:sg-b",
                "protocol": "tcp",
                "ports": "443",
                "severity": "critical",
            }
        ]
        report = analyze_plan_dicts([plan], invariants=invariants)
        self.assertTrue(report.has_blocking_failures)
        self.assertFalse(report.invariant_results[0].passed)
        self.assertEqual(report.invariant_results[0].status, "unknown")
        self.assertIn("restricted cidr", report.invariant_results[0].detail.lower())

    def test_p0_17_out_of_range_ports_rejected_fail_closed(self) -> None:
        """Invalid ports like 84430 or 65536 must fail closed as UNKNOWN (never silently pass)."""
        plan = _sg_plan(
            "sg-app",
            "prod-app",
            [{"ip_protocol": "tcp", "from_port": 8443, "to_port": 8443, "cidr_ipv4": "0.0.0.0/0"}],
        )
        for bad_port in ("84430", "65536", "-1", "9000-8000", "abc"):
            invariants = [
                {
                    "name": f"Bad port {bad_port}",
                    "assert": "unreachable",
                    "from": "internet",
                    "to": "sg:prod-app",
                    "protocol": "tcp",
                    "ports": bad_port,
                    "severity": "critical",
                }
            ]
            report = analyze_plan_dicts([plan], invariants=invariants)
            self.assertTrue(report.has_blocking_failures, f"Expected failure for port {bad_port}")
            self.assertFalse(report.invariant_results[0].passed)
            self.assertEqual(report.invariant_results[0].status, "unknown")

    def test_p0_18_malformed_and_errored_plans_rejected(self) -> None:
        """Plans with invalid section types or errored=true must raise InvalidTerraformPlanError."""
        from planreach.parsers.terraform_aws import InvalidTerraformPlanError

        bad_plans = [
            {"planned_values": False},
            {"resource_changes": {}},
            {"prior_state": "invalid"},
            {"errored": True, "format_version": "1.2", "resource_changes": []},
        ]
        for bad in bad_plans:
            with self.assertRaises(InvalidTerraformPlanError, msg=f"Should reject {bad}"):
                analyze_plan_dicts([bad])

    def test_p1_19_check_and_diff_agree_on_restricted_cidr_narrowing(self) -> None:
        """Narrowing SG-A egress from 0.0.0.0/0 to 192.0.2.1/32 emits INDETERMINATE (not REMOVED) in diff."""
        plan = {
            "format_version": "1.2",
            "prior_state": {
                "values": {
                    "root_module": {
                        "resources": [
                            {"address": "aws_security_group.a", "type": "aws_security_group", "values": {"id": "sg-a", "name": "sg-a", "ingress": [], "egress": []}},
                            {"address": "aws_security_group.b", "type": "aws_security_group", "values": {"id": "sg-b", "name": "sg-b", "ingress": [], "egress": []}},
                            {"address": "aws_vpc_security_group_egress_rule.a_out", "type": "aws_vpc_security_group_egress_rule", "values": {"security_group_id": "sg-a", "ip_protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_ipv4": "0.0.0.0/0"}},
                            {"address": "aws_vpc_security_group_ingress_rule.b_in", "type": "aws_vpc_security_group_ingress_rule", "values": {"security_group_id": "sg-b", "ip_protocol": "tcp", "from_port": 443, "to_port": 443, "referenced_security_group_id": "sg-a"}},
                        ]
                    }
                }
            },
            "planned_values": {
                "root_module": {
                    "resources": [
                        {"address": "aws_security_group.a", "type": "aws_security_group", "values": {"id": "sg-a", "name": "sg-a", "ingress": [], "egress": []}},
                        {"address": "aws_security_group.b", "type": "aws_security_group", "values": {"id": "sg-b", "name": "sg-b", "ingress": [], "egress": []}},
                        {"address": "aws_vpc_security_group_egress_rule.a_out", "type": "aws_vpc_security_group_egress_rule", "values": {"security_group_id": "sg-a", "ip_protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_ipv4": "192.0.2.1/32"}},
                        {"address": "aws_vpc_security_group_ingress_rule.b_in", "type": "aws_vpc_security_group_ingress_rule", "values": {"security_group_id": "sg-b", "ip_protocol": "tcp", "from_port": 443, "to_port": 443, "referenced_security_group_id": "sg-a"}},
                    ]
                }
            },
        }
        report = analyze_plan_dicts([plan])
        sg_changes = [c for c in report.connectivity_changes if "sg-a" in c.source and "sg-b" in c.destination]
        self.assertEqual(len(sg_changes), 1)
        self.assertEqual(sg_changes[0].change_type, "INDETERMINATE")
        self.assertEqual(report.stats["removed_paths"], 0)
        self.assertEqual(report.stats["indeterminate_paths"], 1)

    def test_p0_20_misspelled_yaml_invariant_keys_rejected(self) -> None:
        """Misspelled YAML keys like `protcol: udp` must fail closed (both YAML load and dict evaluation)."""
        import tempfile
        from pathlib import Path
        from planreach.engine.invariants import load_invariants_yaml

        plan = _sg_plan(
            "sg-app",
            "prod-app",
            [{"ip_protocol": "tcp", "from_port": 8443, "to_port": 8443, "cidr_ipv4": "0.0.0.0/0"}],
        )
        # In-memory evaluation fails closed as unknown
        rep = analyze_plan_dicts(
            [plan],
            invariants=[
                {
                    "name": "Misspelled key",
                    "assert": "reachable",
                    "from": "internet",
                    "to": "sg:prod-app",
                    "protcol": "udp",
                    "ports": "8443",
                }
            ],
        )
        self.assertTrue(rep.has_blocking_failures)
        self.assertFalse(rep.invariant_results[0].passed)
        self.assertEqual(rep.invariant_results[0].status, "unknown")
        self.assertIn("protcol", rep.invariant_results[0].detail)

        # YAML file loader rejects misspelled key with ValueError
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_yaml = Path(tmpdir) / "bad.yaml"
            bad_yaml.write_text(
                "invariants:\n  - assert: reachable\n    from: internet\n    to: sg:prod-app\n    protcol: udp\n    ports: 8443\n",
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                load_invariants_yaml(bad_yaml)

    def test_p1_21_symmetric_connectivity_uncertainty_transitions(self) -> None:
        """Verify symmetric 3-state diff: Unknown->Reachable, Blocked->Unknown, and Unknown->Blocked all emit INDETERMINATE."""

        def _sg_pair_resources(egress_cidr: str | None) -> list[dict[str, Any]]:
            res: list[dict[str, Any]] = [
                {"address": "aws_security_group.a", "type": "aws_security_group", "values": {"id": "sg-a", "name": "sg-a", "ingress": [], "egress": []}},
                {"address": "aws_security_group.b", "type": "aws_security_group", "values": {"id": "sg-b", "name": "sg-b", "ingress": [], "egress": []}},
                {"address": "aws_vpc_security_group_ingress_rule.b_in", "type": "aws_vpc_security_group_ingress_rule", "values": {"security_group_id": "sg-b", "ip_protocol": "tcp", "from_port": 443, "to_port": 443, "referenced_security_group_id": "sg-a"}},
            ]
            if egress_cidr is not None:
                res.append(
                    {"address": "aws_vpc_security_group_egress_rule.a_out", "type": "aws_vpc_security_group_egress_rule", "values": {"security_group_id": "sg-a", "ip_protocol": "tcp", "from_port": 443, "to_port": 443, "cidr_ipv4": egress_cidr}}
                )
            return res

        cases = [
            ("Unknown -> Reachable", "192.0.2.1/32", "0.0.0.0/0"),
            ("Blocked -> Unknown", None, "192.0.2.1/32"),
            ("Unknown -> Blocked", "192.0.2.1/32", None),
        ]
        for label, before_cidr, after_cidr in cases:
            plan = {
                "format_version": "1.2",
                "prior_state": {"values": {"root_module": {"resources": _sg_pair_resources(before_cidr)}}},
                "planned_values": {"root_module": {"resources": _sg_pair_resources(after_cidr)}},
            }
            rep = analyze_plan_dicts([plan])
            sg_changes = [c for c in rep.connectivity_changes if "sg-a" in c.source and "sg-b" in c.destination]
            self.assertEqual(len(sg_changes), 1, f"{label}: expected 1 INDETERMINATE change, got {sg_changes}")
            self.assertEqual(sg_changes[0].change_type, "INDETERMINATE", f"{label} failed")
            self.assertEqual(rep.stats["opened_paths"], 0, f"{label} should not report OPENED")
            self.assertEqual(rep.stats["removed_paths"], 0, f"{label} should not report REMOVED")

    def test_p0_22_unresolved_sg_rule_target_fails_closed_as_unknown(self) -> None:
        """Issue 01: Standalone SG rule with unresolvable security_group_id or peer target must return UNKNOWN."""
        # Case A: standalone ingress rule whose security_group_id cannot be determined at plan time
        plan_unresolved_target = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_security_group.db",
                            "type": "aws_security_group",
                            "values": {"id": "sg-db", "name": "prod-db", "ingress": [], "egress": []},
                        },
                        {
                            "address": "aws_vpc_security_group_ingress_rule.dynamic_rule",
                            "type": "aws_vpc_security_group_ingress_rule",
                            "values": {
                                "security_group_id": None,
                                "ip_protocol": "tcp",
                                "from_port": 5432,
                                "to_port": 5432,
                                "cidr_ipv4": "0.0.0.0/0",
                            },
                        },
                    ]
                }
            },
        }
        invariants = [
            {
                "name": "DB unreachable from Internet",
                "assert": "unreachable",
                "from": "internet",
                "to": "sg:prod-db",
                "protocol": "tcp",
                "ports": "5432",
                "severity": "critical",
            }
        ]
        rep = analyze_plan_dicts([plan_unresolved_target], invariants=invariants)
        self.assertTrue(rep.has_blocking_failures)
        self.assertFalse(rep.invariant_results[0].passed)
        self.assertEqual(rep.invariant_results[0].status, "unknown")
        self.assertIn("TERRAFORM_UNRESOLVED_RULE_TARGET", {f.code for f in rep.findings})

        # Case B: standalone rule with known target SG but unresolved peer (e.g., prefix_list_id or null ref)
        plan_unresolved_peer = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_security_group.db",
                            "type": "aws_security_group",
                            "values": {"id": "sg-db", "name": "prod-db", "ingress": [], "egress": []},
                        },
                        {
                            "address": "aws_vpc_security_group_ingress_rule.pl_rule",
                            "type": "aws_vpc_security_group_ingress_rule",
                            "values": {
                                "security_group_id": "sg-db",
                                "ip_protocol": "tcp",
                                "from_port": 5432,
                                "to_port": 5432,
                                "prefix_list_id": "pl-12345678",
                            },
                        },
                    ]
                }
            },
        }
        rep_peer = analyze_plan_dicts([plan_unresolved_peer], invariants=invariants)
        self.assertTrue(rep_peer.has_blocking_failures)
        self.assertFalse(rep_peer.invariant_results[0].passed)
        self.assertEqual(rep_peer.invariant_results[0].status, "unknown")

    def test_p0_23_connectivity_diff_no_false_removal_on_cidr_replacement(self) -> None:
        """Issue 02: Replacing an SG-referenced rule with an equivalent CIDR rule must not report a false REMOVED."""
        base_resources = [
            {"address": "aws_vpc.main", "type": "aws_vpc", "values": {"id": "vpc-1", "cidr_block": "10.0.0.0/16"}},
            {"address": "aws_security_group.alb", "type": "aws_security_group", "values": {"id": "sg-alb", "name": "prod-alb", "vpc_id": "vpc-1", "ingress": [], "egress": []}},
            {"address": "aws_security_group.app", "type": "aws_security_group", "values": {"id": "sg-app", "name": "prod-app", "vpc_id": "vpc-1", "ingress": [], "egress": []}},
            {"address": "aws_vpc_security_group_egress_rule.alb_out", "type": "aws_vpc_security_group_egress_rule", "values": {"security_group_id": "sg-alb", "ip_protocol": "tcp", "from_port": 8080, "to_port": 8080, "cidr_ipv4": "10.0.0.0/16"}},
        ]
        # Before: app allows SG-referenced alb; After: app allows full VPC CIDR 10.0.0.0/16 (still covers alb!)
        plan = {
            "format_version": "1.2",
            "prior_state": {
                "values": {
                    "root_module": {
                        "resources": [
                            *base_resources,
                            {"address": "aws_vpc_security_group_ingress_rule.app_in", "type": "aws_vpc_security_group_ingress_rule", "values": {"security_group_id": "sg-app", "ip_protocol": "tcp", "from_port": 8080, "to_port": 8080, "referenced_security_group_id": "sg-alb"}},
                        ]
                    }
                }
            },
            "planned_values": {
                "root_module": {
                    "resources": [
                        *base_resources,
                        {"address": "aws_vpc_security_group_ingress_rule.app_in", "type": "aws_vpc_security_group_ingress_rule", "values": {"security_group_id": "sg-app", "ip_protocol": "tcp", "from_port": 8080, "to_port": 8080, "cidr_ipv4": "10.0.0.0/16"}},
                    ]
                }
            },
        }
        rep = analyze_plan_dicts([plan])
        alb_to_app_removed = [
            c
            for c in rep.connectivity_changes
            if c.change_type == "REMOVED" and "prod-alb" in c.source and "prod-app" in c.destination
        ]
        self.assertEqual(alb_to_app_removed, [], f"False REMOVED reported: {alb_to_app_removed}")

        # Reverse direction (CIDR -> SG-ref): must not report a false OPENED for alb -> app
        plan_rev = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": plan["planned_values"]["root_module"]}},
            "planned_values": {"root_module": plan["prior_state"]["values"]["root_module"]},
        }
        rep_rev = analyze_plan_dicts([plan_rev])
        alb_to_app_opened = [
            c
            for c in rep_rev.connectivity_changes
            if c.change_type == "OPENED" and "prod-alb" in c.source and "prod-app" in c.destination
        ]
        self.assertEqual(alb_to_app_opened, [], f"False OPENED reported: {alb_to_app_opened}")

    def test_p0_24_unknown_nacl_rules_propagate_unknown_to_nacl_invariants(self) -> None:
        """Issue 03: Unknown NACL rules must fail closed (UNKNOWN) on no_shadowed_rules & no_stateless_traps."""
        plan = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_network_acl.dyn",
                            "type": "aws_network_acl",
                            "values": {"id": "acl-dyn", "vpc_id": "vpc-1", "ingress": [], "egress": []},
                        }
                    ]
                }
            },
            "resource_changes": [
                {
                    "address": "aws_network_acl.dyn",
                    "type": "aws_network_acl",
                    "change": {
                        "actions": ["create"],
                        "before": None,
                        "after": {"id": "acl-dyn", "vpc_id": "vpc-1", "ingress": [], "egress": []},
                        "after_unknown": {"ingress": True},
                    },
                }
            ],
        }
        invariants = [
            {"name": "No shadowed rules", "assert": "no_shadowed_rules", "severity": "high"},
            {"name": "No stateless traps", "assert": "no_stateless_traps", "severity": "high"},
        ]
        rep = analyze_plan_dicts([plan], invariants=invariants)
        self.assertTrue(rep.has_blocking_failures)
        for inv in rep.invariant_results:
            self.assertFalse(inv.passed, f"{inv.name} should not pass with unknown NACL rules")
            self.assertEqual(inv.status, "unknown")

    def test_p0_25_malformed_nested_terraform_plans_rejected(self) -> None:
        """Issue 04: Malformed nested resource structures in Terraform plans must raise InvalidTerraformPlanError."""
        from planreach.parsers.terraform_aws import InvalidTerraformPlanError

        bad_plans: list[dict[str, Any]] = [
            {"planned_values": {"root_module": "not-a-dict"}},
            {"planned_values": {"root_module": {"resources": ["not-a-dict"]}}},
            {"planned_values": {"root_module": {"resources": [{"type": "aws_security_group"}]}}},
            {
                "planned_values": {
                    "root_module": {
                        "resources": [
                            {"address": "aws_security_group.x", "type": "aws_security_group", "values": "corrupt"}
                        ]
                    }
                }
            },
            {
                "planned_values": {
                    "root_module": {
                        "resources": [
                            {
                                "address": "aws_security_group.x",
                                "type": "aws_security_group",
                                "values": {"ingress": "not-a-list"},
                            }
                        ]
                    }
                }
            },
            {
                "planned_values": {
                    "root_module": {
                        "resources": [
                            {
                                "address": "aws_security_group.x",
                                "type": "aws_security_group",
                                "values": {"ingress": [{"cidr_blocks": "0.0.0.0/0"}]},
                            }
                        ]
                    }
                }
            },
            {"planned_values": {"root_module": {"child_modules": ["not-a-module"]}}},
            {"prior_state": {"values": "corrupt"}},
            {"resource_changes": ["not-a-dict"]},
            {"resource_changes": [{"address": "aws_vpc.v", "type": "aws_vpc", "change": "bad"}]},
        ]
        for bad in bad_plans:
            with self.assertRaises(InvalidTerraformPlanError, msg=f"Should reject malformed plan: {bad}"):
                analyze_plan_dicts([bad])

    def test_p0_26_incomplete_terraform_plan_rejected(self) -> None:
        """Issue 05: Plans with complete=false must raise InvalidTerraformPlanError and exit 4 in CLI."""
        import json
        import tempfile
        from pathlib import Path
        from planreach.cli import main as cli_main
        from planreach.parsers.terraform_aws import InvalidTerraformPlanError

        incomplete_plan = {
            "format_version": "1.2",
            "complete": False,
            "planned_values": {"root_module": {"resources": []}},
        }
        with self.assertRaises(InvalidTerraformPlanError):
            analyze_plan_dicts([incomplete_plan])

        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "partial.json"
            p.write_text(json.dumps(incomplete_plan), encoding="utf-8")
            rc = cli_main(["diff", str(p)])
            self.assertEqual(rc, 4)

    def test_p0_27_default_network_acl_supported_for_unassociated_subnets(self) -> None:
        """Issue 06: aws_default_network_acl governs VPC subnets without custom NACLs and catches conflicts."""
        plan = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {"address": "aws_vpc.main", "type": "aws_vpc", "values": {"id": "vpc-1", "cidr_block": "10.0.0.0/16"}},
                        {"address": "aws_subnet.pub", "type": "aws_subnet", "values": {"id": "sub-pub", "vpc_id": "vpc-1", "cidr_block": "10.0.1.0/24", "tags": {"Name": "pub-a"}}},
                        {
                            "address": "aws_route_table.pub_rt",
                            "type": "aws_route_table",
                            "values": {"id": "rtb-pub", "vpc_id": "vpc-1", "route": [{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-1"}]},
                        },
                        {"address": "aws_route_table_association.pub_assoc", "type": "aws_route_table_association", "values": {"route_table_id": "rtb-pub", "subnet_id": "sub-pub"}},
                        # Locked-down aws_default_network_acl (allows only 443, blocks 22, and has shadowed rule #200)
                        {
                            "address": "aws_default_network_acl.default",
                            "type": "aws_default_network_acl",
                            "values": {
                                "id": "acl-default",
                                "default_network_acl_id": "acl-default",
                                "vpc_id": "vpc-1",
                                "ingress": [
                                    {"rule_no": 100, "protocol": "tcp", "action": "allow", "cidr_block": "0.0.0.0/0", "from_port": 443, "to_port": 443},
                                    {"rule_no": 200, "protocol": "tcp", "action": "deny", "cidr_block": "198.51.100.0/24", "from_port": 443, "to_port": 443},
                                ],
                                "egress": [
                                    {"rule_no": 100, "protocol": "tcp", "action": "allow", "cidr_block": "0.0.0.0/0", "from_port": 1024, "to_port": 65535},
                                ],
                            },
                        },
                    ]
                }
            },
        }
        invariants = [
            {"name": "HTTPS allowed by default NACL", "assert": "reachable", "from": "internet", "to": "subnet:pub-a", "protocol": "tcp", "ports": "443", "severity": "critical"},
            {"name": "SSH blocked by default NACL", "assert": "unreachable", "from": "internet", "to": "subnet:pub-a", "protocol": "tcp", "ports": "22", "severity": "critical"},
            {"name": "No shadowed rules catches default NACL", "assert": "no_shadowed_rules", "severity": "high"},
        ]
        rep = analyze_plan_dicts([plan], invariants=invariants)
        by_name = {r.name: r for r in rep.invariant_results}
        self.assertTrue(by_name["HTTPS allowed by default NACL"].passed)
        self.assertTrue(by_name["SSH blocked by default NACL"].passed)
        self.assertFalse(by_name["No shadowed rules catches default NACL"].passed)
        self.assertIn("NACL_SHADOWED_CONTRADICTION", {f.code for f in rep.findings})

    def test_p0_28_vpc_peering_reachability_validates_same_peering_and_vpcs(self) -> None:
        """Issue 07: Cross-VPC peering must validate matching peering IDs and correct VPC endpoints."""

        def _peering_plan(
            fwd_pcx: str,
            rev_pcx: str,
            peerings: list[dict[str, Any]],
        ) -> dict[str, Any]:
            return {
                "format_version": "1.2",
                "prior_state": {"values": {"root_module": {"resources": []}}},
                "planned_values": {
                    "root_module": {
                        "resources": [
                            {"address": "aws_vpc.a", "type": "aws_vpc", "values": {"id": "vpc-a", "cidr_block": "10.1.0.0/16"}},
                            {"address": "aws_vpc.b", "type": "aws_vpc", "values": {"id": "vpc-b", "cidr_block": "10.2.0.0/16"}},
                            {"address": "aws_vpc.c", "type": "aws_vpc", "values": {"id": "vpc-c", "cidr_block": "10.3.0.0/16"}},
                            {"address": "aws_subnet.sa", "type": "aws_subnet", "values": {"id": "sub-a", "vpc_id": "vpc-a", "cidr_block": "10.1.1.0/24", "tags": {"Name": "sub-a"}}},
                            {"address": "aws_subnet.sb", "type": "aws_subnet", "values": {"id": "sub-b", "vpc_id": "vpc-b", "cidr_block": "10.2.1.0/24", "tags": {"Name": "sub-b"}}},
                            {"address": "aws_route_table.rta", "type": "aws_route_table", "values": {"id": "rtb-a", "vpc_id": "vpc-a", "route": [{"cidr_block": "10.2.0.0/16", "vpc_peering_connection_id": fwd_pcx}]}},
                            {"address": "aws_route_table.rtb", "type": "aws_route_table", "values": {"id": "rtb-b", "vpc_id": "vpc-b", "route": [{"cidr_block": "10.1.0.0/16", "vpc_peering_connection_id": rev_pcx}]}},
                            {"address": "aws_route_table_association.aa", "type": "aws_route_table_association", "values": {"route_table_id": "rtb-a", "subnet_id": "sub-a"}},
                            {"address": "aws_route_table_association.ab", "type": "aws_route_table_association", "values": {"route_table_id": "rtb-b", "subnet_id": "sub-b"}},
                            *peerings,
                        ]
                    }
                },
            }

        inv_reach = [{"name": "A->B", "assert": "reachable", "from": "subnet:sub-a", "to": "subnet:sub-b", "protocol": "tcp", "ports": "443", "severity": "critical"}]
        inv_unreach = [{"name": "A->B blocked", "assert": "unreachable", "from": "subnet:sub-a", "to": "subnet:sub-b", "protocol": "tcp", "ports": "443", "severity": "critical"}]

        # 1. Valid peering connecting vpc-a <-> vpc-b referenced by both routes -> REACHABLE
        valid_pcx = [{"address": "aws_vpc_peering_connection.ab", "type": "aws_vpc_peering_connection", "values": {"id": "pcx-ab", "vpc_id": "vpc-a", "peer_vpc_id": "vpc-b"}}]
        rep_ok = analyze_plan_dicts([_peering_plan("pcx-ab", "pcx-ab", valid_pcx)], invariants=inv_reach)
        self.assertTrue(rep_ok.invariant_results[0].passed)

        # 2. Mismatched peering IDs on forward vs reverse routes -> UNREACHABLE
        two_pcx = [
            {"address": "aws_vpc_peering_connection.ac", "type": "aws_vpc_peering_connection", "values": {"id": "pcx-ac", "vpc_id": "vpc-a", "peer_vpc_id": "vpc-c"}},
            {"address": "aws_vpc_peering_connection.bc", "type": "aws_vpc_peering_connection", "values": {"id": "pcx-bc", "vpc_id": "vpc-b", "peer_vpc_id": "vpc-c"}},
        ]
        rep_mismatch = analyze_plan_dicts([_peering_plan("pcx-ac", "pcx-bc", two_pcx)], invariants=inv_unreach)
        self.assertTrue(rep_mismatch.invariant_results[0].passed)
        self.assertEqual(rep_mismatch.invariant_results[0].status, "passed")

        # 3. Same peering ID on both routes, but peering connects vpc-a <-> vpc-c (wrong peer VPC) -> UNREACHABLE
        wrong_pcx = [{"address": "aws_vpc_peering_connection.ac", "type": "aws_vpc_peering_connection", "values": {"id": "pcx-ac", "vpc_id": "vpc-a", "peer_vpc_id": "vpc-c"}}]
        rep_wrong_vpc = analyze_plan_dicts([_peering_plan("pcx-ac", "pcx-ac", wrong_pcx)], invariants=inv_unreach)
        self.assertTrue(rep_wrong_vpc.invariant_results[0].passed)

        # 4. Same external peering ID not modeled in plan -> UNKNOWN (fail closed!)
        rep_ext = analyze_plan_dicts([_peering_plan("pcx-external", "pcx-external", [])], invariants=inv_reach)
        self.assertFalse(rep_ext.invariant_results[0].passed)
        self.assertEqual(rep_ext.invariant_results[0].status, "unknown")

    def test_p0_29_duplicate_yaml_keys_rejected(self) -> None:
        """Issue 08: Duplicate keys in planreach.yaml must raise ValueError instead of silently overwriting."""
        import tempfile
        from pathlib import Path
        from planreach.engine.invariants import load_invariants_yaml

        dup_nested = (
            "version: 1\n"
            "invariants:\n"
            "  - name: Duplicate ports\n"
            "    assert: unreachable\n"
            "    from: internet\n"
            "    to: sg:prod-db\n"
            "    protocol: tcp\n"
            "    ports: '5432'\n"
            "    ports: '80'\n"
        )
        dup_top = (
            "version: 1\n"
            "invariants:\n"
            "  - name: First block\n"
            "    assert: no_shadowed_rules\n"
            "invariants:\n"
            "  - name: Second block\n"
            "    assert: no_stateless_traps\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            for idx, content in enumerate((dup_nested, dup_top)):
                p = Path(tmpdir) / f"dup_{idx}.yaml"
                p.write_text(content, encoding="utf-8")
                with self.assertRaises(ValueError, msg=f"Should reject duplicate keys in case {idx}"):
                    load_invariants_yaml(p)


if __name__ == "__main__":
    unittest.main()
