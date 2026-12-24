"""Tests for NACL conflict detection, stateless return traps, and SG structural hazards."""

from __future__ import annotations

import unittest

from planreach.engine.nacl_conflicts import compute_effective_nacl
from planreach.engine.sg_hazards import analyze_sg_hazards
from planreach.models.network import (
    NACLRule,
    NetworkACL,
    NetworkSnapshot,
    SecurityGroup,
    SecurityGroupRule,
)


class TestNACLAndSGEngines(unittest.TestCase):
    def test_nacl_full_shadowing_and_redundancy(self) -> None:
        nacl = NetworkACL(
            address="aws_network_acl.private",
            name="private",
            rules=[
                NACLRule(100, "ingress", "allow", "all", 0, 0, cidr_block="10.0.0.0/16"),
                # Shadowed contradiction: rule #200 DENY is completely overridden by #100 ALLOW
                NACLRule(200, "ingress", "deny", "tcp", 5432, 5432, cidr_block="10.0.2.0/24"),
                # Redundant rule: rule #300 ALLOW is already allowed by #100 ALLOW
                NACLRule(300, "ingress", "allow", "tcp", 443, 443, cidr_block="10.0.1.0/24"),
                # Clean egress covering return traffic so no stateless trap fires
                NACLRule(100, "egress", "allow", "all", 0, 0, cidr_block="10.0.0.0/16"),
            ],
        )
        _, findings = compute_effective_nacl(nacl)
        codes = [f.code for f in findings]
        self.assertIn("NACL_SHADOWED_CONTRADICTION", codes)
        self.assertIn("NACL_REDUNDANT_RULE", codes)
        self.assertNotIn("NACL_STATELESS_RETURN_TRAP", codes)

    def test_nacl_partial_shadowing(self) -> None:
        nacl = NetworkACL(
            address="aws_network_acl.partial",
            rules=[
                NACLRule(100, "ingress", "deny", "tcp", 22, 22, cidr_block="10.0.1.0/24"),
                NACLRule(200, "ingress", "allow", "tcp", 22, 22, cidr_block="10.0.0.0/16"),
                NACLRule(100, "egress", "allow", "tcp", 1024, 65535, cidr_block="10.0.0.0/16"),
            ],
        )
        _, findings = compute_effective_nacl(nacl)
        codes = [f.code for f in findings]
        self.assertIn("NACL_PARTIALLY_SHADOWED", codes)
        self.assertNotIn("NACL_SHADOWED_CONTRADICTION", codes)

    def test_nacl_stateless_return_trap_and_clean_pass(self) -> None:
        # Broken NACL: allows inbound 443, forgets outbound 1024-65535
        broken = NetworkACL(
            address="aws_network_acl.broken_pub",
            rules=[
                NACLRule(100, "ingress", "allow", "tcp", 443, 443, cidr_block="0.0.0.0/0"),
                NACLRule(100, "egress", "allow", "tcp", 443, 443, cidr_block="0.0.0.0/0"),
            ],
        )
        _, broken_findings = compute_effective_nacl(broken)
        self.assertTrue(any(f.code == "NACL_STATELESS_RETURN_TRAP" for f in broken_findings))

        # Fixed NACL: allows inbound 443 + outbound 1024-65535
        fixed = NetworkACL(
            address="aws_network_acl.fixed_pub",
            rules=[
                NACLRule(100, "ingress", "allow", "tcp", 443, 443, cidr_block="0.0.0.0/0"),
                NACLRule(100, "egress", "allow", "tcp", 1024, 65535, cidr_block="0.0.0.0/0"),
            ],
        )
        _, fixed_findings = compute_effective_nacl(fixed)
        self.assertFalse(any(f.code == "NACL_STATELESS_RETURN_TRAP" for f in fixed_findings))

    def test_sg_inline_standalone_conflict_and_sensitive_port(self) -> None:
        before = NetworkSnapshot()
        after = NetworkSnapshot(
            security_groups={
                "aws_security_group.web": SecurityGroup(
                    address="aws_security_group.web",
                    name="web",
                    has_inline_ingress=True,
                    has_standalone_ingress=True,
                    rules=[
                        SecurityGroupRule(
                            direction="ingress",
                            protocol="tcp",
                            from_port=22,
                            to_port=22,
                            cidr_blocks=["0.0.0.0/0"],
                            source_address="aws_vpc_security_group_ingress_rule.ssh",
                        )
                    ],
                )
            },
            external_sg_refs={"sg-0external999"},
        )
        findings = analyze_sg_hazards(before, after)
        codes = [f.code for f in findings]
        self.assertIn("SG_INLINE_STANDALONE_CONFLICT", codes)
        self.assertIn("SG_SENSITIVE_PUBLIC_EXPOSURE", codes)
        self.assertIn("EXTERNAL_SG_REFERENCE", codes)


if __name__ == "__main__":
    unittest.main()
