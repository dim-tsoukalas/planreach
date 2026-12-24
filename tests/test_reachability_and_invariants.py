"""End-to-end tests for Terraform plan parsing, (known after apply) resolution, multi-state merging, and invariants."""

from __future__ import annotations

import unittest
from pathlib import Path

from planreach.engine.analyzer import analyze_plan_dicts, analyze_plan_files

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples" / "ai-agent-alb-outage"


class TestReachabilityAndInvariants(unittest.TestCase):
    def test_flagship_ai_agent_alb_outage_fixture(self) -> None:
        plan_path = EXAMPLES_DIR / "plan.json"
        inv_path = EXAMPLES_DIR / "planreach.yaml"

        report = analyze_plan_files([plan_path], invariants_path=inv_path)

        # Must catch:
        # 1. REMOVED connectivity prod-alb -> prod-app:8080 (actually prod-app now allows 0.0.0.0/0!)
        # 2. OPENED connectivity Internet -> prod-app:8080
        # 3. Shadowed NACL rule #200 in private NACL
        # 4. Stateless return-port trap in public NACL
        # 5. Blocking invariant failures
        self.assertTrue(report.has_blocking_failures)
        finding_codes = {f.code for f in report.findings}
        self.assertIn("NACL_SHADOWED_CONTRADICTION", finding_codes)
        self.assertIn("NACL_STATELESS_RETURN_TRAP", finding_codes)

        # Verify Internet -> prod-app:8443 was detected as OPENED and prod-alb -> prod-app:8080 as REMOVED
        opened_to_app = [
            c
            for c in report.connectivity_changes
            if c.change_type == "OPENED" and "prod-app" in c.destination and "Internet" in c.source
        ]
        removed_alb_to_app = [
            c
            for c in report.connectivity_changes
            if c.change_type == "REMOVED" and "prod-alb" in c.source and "prod-app" in c.destination
        ]
        self.assertTrue(len(opened_to_app) >= 1)
        self.assertTrue(len(removed_alb_to_app) >= 1)

        # Verify invariants: DB unreachable passes; App exposure, ALB->App 8080, shadowed, stateless fail
        inv_by_name = {r.name: r.passed for r in report.invariant_results}
        self.assertTrue(inv_by_name["Production DB never reachable from Internet"])
        self.assertFalse(inv_by_name["App tier never directly exposed to Internet"])
        self.assertFalse(inv_by_name["ALB must reach app tier on 8080"])
        self.assertFalse(inv_by_name["No shadowed or contradictory NACL rules"])
        self.assertFalse(inv_by_name["No stateless NACL return-port traps"])

    def test_known_after_apply_configuration_ref_linking(self) -> None:
        """Brand-new SGs have id=None in planned_values; PlanReach resolves them via configuration.expressions."""
        plan = {
            "format_version": "1.2",
            "configuration": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_vpc_security_group_egress_rule.alb_out",
                            "expressions": {
                                "security_group_id": {"references": ["aws_security_group.alb.id"]},
                                "referenced_security_group_id": {"references": ["aws_security_group.api.id"]},
                            },
                        },
                        {
                            "address": "aws_vpc_security_group_ingress_rule.api_in",
                            "expressions": {
                                "security_group_id": {"references": ["aws_security_group.api.id"]},
                                "referenced_security_group_id": {"references": ["aws_security_group.alb.id"]},
                            },
                        },
                    ]
                }
            },
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_security_group.alb",
                            "type": "aws_security_group",
                            "values": {"id": None, "name": "new-alb", "ingress": [], "egress": []},
                        },
                        {
                            "address": "aws_security_group.api",
                            "type": "aws_security_group",
                            "values": {"id": None, "name": "new-api", "ingress": [], "egress": []},
                        },
                        {
                            "address": "aws_vpc_security_group_egress_rule.alb_out",
                            "type": "aws_vpc_security_group_egress_rule",
                            "values": {
                                "security_group_id": None,
                                "referenced_security_group_id": None,
                                "ip_protocol": "tcp",
                                "from_port": 8080,
                                "to_port": 8080,
                            },
                        },
                        {
                            "address": "aws_vpc_security_group_ingress_rule.api_in",
                            "type": "aws_vpc_security_group_ingress_rule",
                            "values": {
                                "security_group_id": None,
                                "referenced_security_group_id": None,
                                "ip_protocol": "tcp",
                                "from_port": 8080,
                                "to_port": 8080,
                            },
                        },
                    ]
                }
            },
        }
        invariants = [
            {
                "name": "New ALB reaches new API on 8080",
                "assert": "reachable",
                "from": "sg:new-alb",
                "to": "sg:new-api",
                "protocol": "tcp",
                "ports": "8080",
                "severity": "critical",
            }
        ]
        report = analyze_plan_dicts([plan], invariants=invariants)
        self.assertFalse(report.has_blocking_failures)
        self.assertEqual(report.stats["opened_paths"], 1)
        self.assertTrue(report.invariant_results[0].passed)

    def test_multi_plan_cross_state_merge(self) -> None:
        """Network plan defines SG; App plan adds ingress rule referencing SG by AWS ID."""
        net_plan = {
            "prior_state": {
                "values": {
                    "root_module": {
                        "resources": [
                            {
                                "address": "aws_security_group.shared_db",
                                "type": "aws_security_group",
                                "values": {"id": "sg-shared999", "name": "shared-db", "ingress": [], "egress": []},
                            }
                        ]
                    }
                }
            },
            "planned_values": {
                "values": {},
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_security_group.shared_db",
                            "type": "aws_security_group",
                            "values": {"id": "sg-shared999", "name": "shared-db", "ingress": [], "egress": []},
                        }
                    ]
                },
            },
        }
        app_plan = {
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_vpc_security_group_ingress_rule.bad_db_public",
                            "type": "aws_vpc_security_group_ingress_rule",
                            "values": {
                                "security_group_id": "sg-shared999",
                                "ip_protocol": "tcp",
                                "from_port": 5432,
                                "to_port": 5432,
                                "cidr_ipv4": "0.0.0.0/0",
                            },
                        }
                    ]
                }
            },
        }
        report = analyze_plan_dicts([net_plan, app_plan])
        codes = {f.code for f in report.findings}
        self.assertIn("SG_SENSITIVE_PUBLIC_EXPOSURE", codes)
        self.assertNotIn("EXTERNAL_SG_REFERENCE", codes)


if __name__ == "__main__":
    unittest.main()
