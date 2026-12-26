"""Integration tests against real OpenTofu / Terraform AWS provider-generated plan JSON fixtures."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from planreach.engine.analyzer import analyze_plan_dicts, analyze_plan_files
from planreach.engine.nacl_conflicts import analyze_all_nacls
from planreach.engine.reachability import check_path_reachability
from planreach.models.report import ReachabilityStatus
from planreach.parsers.terraform_aws import load_terraform_plans

FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "opentofu-aws-multimodule"


class TestRealTerraformFixtures(unittest.TestCase):
    def test_real_opentofu_multimodule_aws_plan_end_to_end(self) -> None:
        """Verify PlanReach against an authentic OpenTofu v1.13 + hashicorp/aws v5 multi-module plan."""
        plan_path = FIXTURE_DIR / "plan.json"
        inv_path = FIXTURE_DIR / "planreach.yaml"

        raw = json.loads(plan_path.read_text(encoding="utf-8"))
        self.assertEqual(raw["format_version"], "1.2")
        self.assertIn("terraform_version", raw)
        self.assertEqual(raw["errored"], False)

        # Verify parser resolved cross-module outputs (module.network.vpc_id) & NACL subnet_ids
        parsed = load_terraform_plans([plan_path])
        self.assertEqual(len(parsed.after.vpcs), 1)
        self.assertEqual(len(parsed.after.subnets), 2)
        self.assertEqual(len(parsed.after.security_groups), 3)
        self.assertEqual(len(parsed.after.nacls), 2)
        self.assertEqual(len(parsed.after.route_tables), 2)

        # Cross-module output vpc_id = module.network.vpc_id resolved cleanly to module.network.aws_vpc.main
        self.assertEqual(
            parsed.after.security_groups["aws_security_group.alb"].vpc_ref,
            "module.network.aws_vpc.main",
        )
        # List-typed (known after apply) subnet_ids on aws_network_acl resolved via configuration expressions
        self.assertEqual(
            parsed.after.nacls["module.network.aws_network_acl.public"].subnet_refs,
            ["module.network.aws_subnet.public"],
        )

        # Full pipeline report: must NOT emit false-positive TERRAFORM_UNKNOWN_NETWORK_ATTRIBUTE
        # for omitted Optional+Computed inline blocks when standalone rule/route resources are used
        report = analyze_plan_files([plan_path], invariants_path=inv_path)
        finding_codes = {f.code for f in report.findings}
        self.assertNotIn("TERRAFORM_UNKNOWN_NETWORK_ATTRIBUTE", finding_codes)
        self.assertNotIn("TERRAFORM_UNRESOLVED_RULE_TARGET", finding_codes)
        self.assertIn("NACL_SHADOWED_CONTRADICTION", finding_codes)
        self.assertIn("NACL_STATELESS_RETURN_TRAP", finding_codes)

        inv_by_name = {r.name: r for r in report.invariant_results}
        self.assertTrue(inv_by_name["Production DB never reachable from Internet"].passed)
        self.assertTrue(inv_by_name["ALB reaches app tier on 8080"].passed)
        self.assertTrue(inv_by_name["App tier reaches DB on 5432"].passed)
        self.assertTrue(inv_by_name["Private subnet isolated from inbound Internet"].passed)
        self.assertFalse(inv_by_name["No shadowed or contradictory NACL rules"].passed)
        self.assertFalse(inv_by_name["No stateless NACL return-port traps"].passed)

        # Public subnet has IGW route, but its NACL omits ephemeral return ports -> BLOCKED
        nacls, _ = analyze_all_nacls(parsed.after)
        pub_check = check_path_reachability(
            parsed.after, nacls, src="internet", dst="subnet:prod-public", protocol="tcp", ports="443"
        )
        self.assertEqual(pub_check.status, ReachabilityStatus.UNREACHABLE)
        self.assertIn("1024-65535", pub_check.reason)

    def test_declared_dynamic_inline_ingress_with_after_unknown_still_fails_closed(self) -> None:
        """If `ingress` IS declared in configuration.expressions AND after_unknown=True, it MUST stay UNKNOWN."""
        plan = {
            "format_version": "1.2",
            "configuration": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_security_group.db",
                            "type": "aws_security_group",
                            "expressions": {
                                "name": {"constant_value": "prod-db"},
                                "ingress": {"references": ["var.dynamic_rules"]},
                            },
                        }
                    ]
                }
            },
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "aws_security_group.db",
                            "type": "aws_security_group",
                            "values": {"id": None, "name": "prod-db"},
                        }
                    ]
                }
            },
            "resource_changes": [
                {
                    "address": "aws_security_group.db",
                    "type": "aws_security_group",
                    "change": {
                        "actions": ["create"],
                        "before": None,
                        "after": {"id": None, "name": "prod-db"},
                        "after_unknown": {"id": True, "ingress": True, "egress": True},
                    },
                }
            ],
        }
        invariants = [
            {
                "name": "DB isolated from Internet",
                "assert": "unreachable",
                "from": "internet",
                "to": "sg:prod-db",
                "protocol": "tcp",
                "ports": "5432",
                "severity": "critical",
            }
        ]
        report = analyze_plan_dicts([plan], invariants=invariants)
        self.assertTrue(report.has_blocking_failures)
        self.assertEqual(report.invariant_results[0].status, "unknown")
        self.assertIn("TERRAFORM_UNKNOWN_NETWORK_ATTRIBUTE", {f.code for f in report.findings})


if __name__ == "__main__":
    unittest.main()
