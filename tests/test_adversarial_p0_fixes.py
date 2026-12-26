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


if __name__ == "__main__":
    unittest.main()
