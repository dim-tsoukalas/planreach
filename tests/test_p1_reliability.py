"""Regression tests for P1 reliability and correctness fixes (IDs 09-19)."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

import yaml

from planreach.cli import main as cli_main
from planreach.engine.analyzer import analyze_plan_dicts
from planreach.engine.invariants import load_invariants_yaml

REPO_ROOT = Path(__file__).resolve().parent.parent


def _minimal_valid_plan() -> dict[str, Any]:
    return {
        "format_version": "1.2",
        "prior_state": {"values": {"root_module": {"resources": []}}},
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "address": "aws_security_group.app",
                        "type": "aws_security_group",
                        "values": {"id": "sg-app", "name": "prod-app", "ingress": [], "egress": []},
                    }
                ]
            }
        },
    }


class TestP1ReliabilityFixes(unittest.TestCase):
    def test_p1_09_invalid_yaml_syntax_returns_exit_code_4_without_traceback(self) -> None:
        """Issue 09: Invalid YAML syntax exits cleanly with code 4 and a readable error."""
        with tempfile.TemporaryDirectory() as tmpdir:
            plan_path = Path(tmpdir) / "plan.json"
            inv_path = Path(tmpdir) / "broken.yaml"
            plan_path.write_text(json.dumps(_minimal_valid_plan()), encoding="utf-8")
            inv_path.write_text("version: 1\ninvariants: [unclosed\n", encoding="utf-8")

            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc = cli_main(["diff", str(plan_path), "--invariants", str(inv_path)])
            self.assertEqual(rc, 4)
            err_txt = err_buf.getvalue()
            self.assertIn("PlanReach input error", err_txt)
            self.assertNotIn("Traceback", err_txt)

    def test_p1_10_empty_invariants_file_rejected(self) -> None:
        """Issue 10: Explicitly supplied YAML with zero assertions must be rejected (exit 4)."""
        with tempfile.TemporaryDirectory() as tmpdir:
            plan_path = Path(tmpdir) / "plan.json"
            inv_path = Path(tmpdir) / "empty_invariants.yaml"
            plan_path.write_text(json.dumps(_minimal_valid_plan()), encoding="utf-8")
            inv_path.write_text("version: 1\ninvariants: []\n", encoding="utf-8")

            with self.assertRaises(ValueError):
                load_invariants_yaml(inv_path)

            err_buf = io.StringIO()
            with redirect_stderr(err_buf):
                rc = cli_main(["diff", str(plan_path), "--invariants", str(inv_path)])
            self.assertEqual(rc, 4)
            self.assertIn("empty", err_buf.getvalue().lower())

    def test_p1_11_unresolved_rt_and_nacl_associations_fail_closed(self) -> None:
        """Issue 11: Unresolved RT and NACL associations emit HIGH findings and return UNKNOWN."""
        # Case A: unresolved NACL association
        plan_nacl_assoc = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {"address": "aws_vpc.v", "type": "aws_vpc", "values": {"id": "vpc-1", "cidr_block": "10.0.0.0/16"}},
                        {"address": "aws_subnet.pub", "type": "aws_subnet", "values": {"id": "sub-pub", "vpc_id": "vpc-1", "cidr_block": "10.0.1.0/24", "tags": {"Name": "pub-a"}}},
                        {"address": "aws_route_table.rt", "type": "aws_route_table", "values": {"id": "rtb-1", "vpc_id": "vpc-1", "route": [{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-1"}]}},
                        {"address": "aws_route_table_association.rta", "type": "aws_route_table_association", "values": {"route_table_id": "rtb-1", "subnet_id": "sub-pub"}},
                        {"address": "aws_network_acl_association.dyn", "type": "aws_network_acl_association", "values": {"network_acl_id": None, "subnet_id": "sub-pub"}},
                    ]
                }
            },
        }
        inv = [{"name": "Pub subnet isolated", "assert": "unreachable", "from": "internet", "to": "subnet:pub-a", "protocol": "tcp", "ports": "443", "severity": "critical"}]
        rep = analyze_plan_dicts([plan_nacl_assoc], invariants=inv)
        self.assertEqual(rep.invariant_results[0].status, "unknown")
        self.assertIn("TERRAFORM_UNRESOLVED_RULE_TARGET", {f.code for f in rep.findings})

        # Case B: unresolved RT association
        plan_rt_assoc = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {"address": "aws_vpc.v", "type": "aws_vpc", "values": {"id": "vpc-1", "cidr_block": "10.0.0.0/16"}},
                        {"address": "aws_subnet.priv", "type": "aws_subnet", "values": {"id": "sub-priv", "vpc_id": "vpc-1", "cidr_block": "10.0.2.0/24", "tags": {"Name": "priv-a"}}},
                        {"address": "aws_route_table.rt", "type": "aws_route_table", "values": {"id": "rtb-1", "vpc_id": "vpc-1", "route": [{"cidr_block": "0.0.0.0/0", "nat_gateway_id": "nat-1"}]}},
                        {"address": "aws_route_table_association.known_good", "type": "aws_route_table_association", "values": {"route_table_id": "rtb-1", "subnet_id": "sub-priv"}},
                        {"address": "aws_route_table_association.dyn", "type": "aws_route_table_association", "values": {"route_table_id": None, "subnet_id": "sub-priv"}},
                    ]
                }
            },
        }
        inv_priv = [{"name": "Priv subnet isolated", "assert": "unreachable", "from": "internet", "to": "subnet:priv-a", "protocol": "tcp", "ports": "443", "severity": "critical"}]
        rep_rt = analyze_plan_dicts([plan_rt_assoc], invariants=inv_priv)
        self.assertEqual(rep_rt.invariant_results[0].status, "unknown")
        self.assertIn("TERRAFORM_UNRESOLVED_RULE_TARGET", {f.code for f in rep_rt.findings})

    def test_p1_12_unsupported_network_resources_and_tgw_routes_reported_and_unknown(self) -> None:
        """Issue 12: Unsupported networking resources are surfaced and TGW/firewall routes fail closed as UNKNOWN."""
        plan = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {"address": "aws_vpc.a", "type": "aws_vpc", "values": {"id": "vpc-a", "cidr_block": "10.1.0.0/16"}},
                        {"address": "aws_vpc.b", "type": "aws_vpc", "values": {"id": "vpc-b", "cidr_block": "10.2.0.0/16"}},
                        {"address": "aws_subnet.sa", "type": "aws_subnet", "values": {"id": "sub-a", "vpc_id": "vpc-a", "cidr_block": "10.1.1.0/24", "tags": {"Name": "sub-a"}}},
                        {"address": "aws_subnet.sb", "type": "aws_subnet", "values": {"id": "sub-b", "vpc_id": "vpc-b", "cidr_block": "10.2.1.0/24", "tags": {"Name": "sub-b"}}},
                        {"address": "aws_ec2_transit_gateway.hub", "type": "aws_ec2_transit_gateway", "values": {"id": "tgw-123"}},
                        {"address": "aws_route_table.rta", "type": "aws_route_table", "values": {"id": "rtb-a", "vpc_id": "vpc-a", "route": [{"cidr_block": "10.2.0.0/16", "transit_gateway_id": "tgw-123"}]}},
                        {"address": "aws_route_table.rtb", "type": "aws_route_table", "values": {"id": "rtb-b", "vpc_id": "vpc-b", "route": [{"cidr_block": "10.1.0.0/16", "transit_gateway_id": "tgw-123"}]}},
                        {"address": "aws_route_table_association.aa", "type": "aws_route_table_association", "values": {"route_table_id": "rtb-a", "subnet_id": "sub-a"}},
                        {"address": "aws_route_table_association.ab", "type": "aws_route_table_association", "values": {"route_table_id": "rtb-b", "subnet_id": "sub-b"}},
                    ]
                }
            },
        }
        inv = [{"name": "A isolated from B", "assert": "unreachable", "from": "subnet:sub-a", "to": "subnet:sub-b", "protocol": "tcp", "ports": "443", "severity": "critical"}]
        rep = analyze_plan_dicts([plan], invariants=inv)
        self.assertIn("UNSUPPORTED_NETWORK_RESOURCE", {f.code for f in rep.findings})
        self.assertFalse(rep.invariant_results[0].passed)
        self.assertEqual(rep.invariant_results[0].status, "unknown")
        self.assertIn("transit_gateway", rep.invariant_results[0].detail.lower())

    def test_p1_13_missing_vpc_nacl_context_returns_unknown_instead_of_assuming_allow_all(self) -> None:
        """Issue 13: Unmodeled external VPC without modeled NACL fails closed as UNKNOWN."""
        plan = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        # No aws_vpc.ext in plan -> parent VPC and its default NACL are external/unverified
                        {"address": "aws_subnet.pub", "type": "aws_subnet", "values": {"id": "sub-pub", "vpc_id": "vpc-external-999", "cidr_block": "10.9.1.0/24", "tags": {"Name": "ext-pub"}}},
                        {"address": "aws_route_table.rt", "type": "aws_route_table", "values": {"id": "rtb-1", "vpc_id": "vpc-external-999", "route": [{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-1"}]}},
                        {"address": "aws_route_table_association.rta", "type": "aws_route_table_association", "values": {"route_table_id": "rtb-1", "subnet_id": "sub-pub"}},
                    ]
                }
            },
        }
        inv = [{"name": "External VPC subnet reachable", "assert": "reachable", "from": "internet", "to": "subnet:ext-pub", "protocol": "tcp", "ports": "443", "severity": "critical"}]
        rep = analyze_plan_dicts([plan], invariants=inv)
        self.assertFalse(rep.invariant_results[0].passed)
        self.assertEqual(rep.invariant_results[0].status, "unknown")
        self.assertIn("vpc-external-999", rep.invariant_results[0].detail)

    def test_p1_14_same_vpc_more_specific_route_override_returns_unknown(self) -> None:
        """Issue 14: Same-VPC subnet traffic steered by a more-specific route override returns UNKNOWN."""
        plan = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {"address": "aws_vpc.main", "type": "aws_vpc", "values": {"id": "vpc-1", "cidr_block": "10.0.0.0/16"}},
                        {"address": "aws_subnet.a", "type": "aws_subnet", "values": {"id": "sub-a", "vpc_id": "vpc-1", "cidr_block": "10.0.1.0/24", "tags": {"Name": "sub-a"}}},
                        {"address": "aws_subnet.b", "type": "aws_subnet", "values": {"id": "sub-b", "vpc_id": "vpc-1", "cidr_block": "10.0.2.0/24", "tags": {"Name": "sub-b"}}},
                        {
                            "address": "aws_route_table.rta",
                            "type": "aws_route_table",
                            "values": {
                                "id": "rtb-a",
                                "vpc_id": "vpc-1",
                                # More-specific /24 route overrides /16 VPC local route via firewall ENI
                                "route": [{"cidr_block": "10.0.2.0/24", "network_interface_id": "eni-firewall-1"}],
                            },
                        },
                        {"address": "aws_route_table_association.aa", "type": "aws_route_table_association", "values": {"route_table_id": "rtb-a", "subnet_id": "sub-a"}},
                    ]
                }
            },
        }
        inv = [{"name": "A reaches B locally", "assert": "reachable", "from": "subnet:sub-a", "to": "subnet:sub-b", "protocol": "tcp", "ports": "443", "severity": "critical"}]
        rep = analyze_plan_dicts([plan], invariants=inv)
        self.assertFalse(rep.invariant_results[0].passed)
        self.assertEqual(rep.invariant_results[0].status, "unknown")
        self.assertIn("more-specific", rep.invariant_results[0].detail.lower())

    def test_p1_15_partial_ephemeral_return_ports_return_unknown_not_reachable(self) -> None:
        """Issue 15: Partial ephemeral return coverage (40000-49999) returns UNKNOWN on both reachable & unreachable."""
        plan = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {"address": "aws_vpc.main", "type": "aws_vpc", "values": {"id": "vpc-1", "cidr_block": "10.0.0.0/16"}},
                        {"address": "aws_subnet.pub", "type": "aws_subnet", "values": {"id": "sub-pub", "vpc_id": "vpc-1", "cidr_block": "10.0.1.0/24", "tags": {"Name": "pub-a"}}},
                        {"address": "aws_subnet.priv", "type": "aws_subnet", "values": {"id": "sub-priv", "vpc_id": "vpc-1", "cidr_block": "10.0.2.0/24", "tags": {"Name": "priv-a"}}},
                        {"address": "aws_route_table.pub_rt", "type": "aws_route_table", "values": {"id": "rtb-pub", "vpc_id": "vpc-1", "route": [{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-1"}]}},
                        {"address": "aws_route_table_association.pub_assoc", "type": "aws_route_table_association", "values": {"route_table_id": "rtb-pub", "subnet_id": "sub-pub"}},
                        {
                            "address": "aws_network_acl.pub_nacl",
                            "type": "aws_network_acl",
                            "values": {
                                "id": "acl-pub",
                                "vpc_id": "vpc-1",
                                "subnet_ids": ["sub-pub"],
                                "ingress": [{"rule_no": 100, "protocol": "tcp", "action": "allow", "cidr_block": "0.0.0.0/0", "from_port": 443, "to_port": 443}],
                                # Partial ephemeral range (only 40000-49999 instead of 1024-65535)
                                "egress": [{"rule_no": 100, "protocol": "tcp", "action": "allow", "cidr_block": "0.0.0.0/0", "from_port": 40000, "to_port": 49999}],
                            },
                        },
                        {
                            "address": "aws_network_acl.priv_nacl",
                            "type": "aws_network_acl",
                            "values": {
                                "id": "acl-priv",
                                "vpc_id": "vpc-1",
                                "subnet_ids": ["sub-priv"],
                                "egress": [{"rule_no": 100, "protocol": "tcp", "action": "allow", "cidr_block": "10.0.1.0/24", "from_port": 443, "to_port": 443}],
                                "ingress": [{"rule_no": 100, "protocol": "tcp", "action": "allow", "cidr_block": "10.0.1.0/24", "from_port": 40000, "to_port": 49999}],
                            },
                        },
                    ]
                }
            },
        }
        invariants = [
            {"name": "Internet->pub reachable", "assert": "reachable", "from": "internet", "to": "subnet:pub-a", "protocol": "tcp", "ports": "443", "severity": "critical"},
            {"name": "Internet->pub unreachable", "assert": "unreachable", "from": "internet", "to": "subnet:pub-a", "protocol": "tcp", "ports": "443", "severity": "critical"},
            {"name": "priv->pub reachable", "assert": "reachable", "from": "subnet:priv-a", "to": "subnet:pub-a", "protocol": "tcp", "ports": "443", "severity": "critical"},
        ]
        rep = analyze_plan_dicts([plan], invariants=invariants)
        for inv in rep.invariant_results:
            self.assertFalse(inv.passed, f"{inv.name} should fail closed on partial ephemeral ports")
            self.assertEqual(inv.status, "unknown")
            self.assertIn("40000-49999", inv.detail)

    def test_p1_16_and_17_fail_on_high_includes_connectivity_changes_and_matches_json(self) -> None:
        """Issues 16 & 17: --fail-on-high covers HIGH connectivity changes and matches JSON has_blocking_failures."""
        # Plan opens Internet -> SG on non-sensitive port 8443 (0 policy findings, 1 HIGH OPENED connectivity change)
        plan = {
            "format_version": "1.2",
            "prior_state": {
                "values": {
                    "root_module": {
                        "resources": [
                            {"address": "aws_security_group.api", "type": "aws_security_group", "values": {"id": "sg-api", "name": "prod-api", "ingress": [], "egress": []}},
                        ]
                    }
                }
            },
            "planned_values": {
                "root_module": {
                    "resources": [
                        {"address": "aws_security_group.api", "type": "aws_security_group", "values": {"id": "sg-api", "name": "prod-api", "ingress": [], "egress": []}},
                        {"address": "aws_vpc_security_group_ingress_rule.open_8443", "type": "aws_vpc_security_group_ingress_rule", "values": {"security_group_id": "sg-api", "ip_protocol": "tcp", "from_port": 8443, "to_port": 8443, "cidr_ipv4": "0.0.0.0/0"}},
                    ]
                }
            },
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "plan.json"
            p.write_text(json.dumps(plan), encoding="utf-8")

            # Without --fail-on-high: exit 0 and JSON has_blocking_failures=False
            out_no_flag = io.StringIO()
            with redirect_stdout(out_no_flag):
                rc0 = cli_main(["diff", str(p), "--format", "json"])
            data0 = json.loads(out_no_flag.getvalue())
            self.assertEqual(rc0, 0)
            self.assertFalse(data0["has_blocking_failures"])
            self.assertEqual(data0["findings"], [])

            # With --fail-on-high: exit 1 and JSON has_blocking_failures=True (centralized decision!)
            out_flag = io.StringIO()
            with redirect_stdout(out_flag):
                rc1 = cli_main(["diff", str(p), "--format", "json", "--fail-on-high"])
            data1 = json.loads(out_flag.getvalue())
            self.assertEqual(rc1, 1)
            self.assertTrue(data1["has_blocking_failures"])
            self.assertTrue(data1["fail_on_high"])

    def test_p1_18_and_19_github_action_safe_env_and_missing_report_guard(self) -> None:
        """Issues 18 & 19: action.yml passes inputs via env (no direct shell interpolation) and guards PR comment."""
        action_path = REPO_ROOT / "action.yml"
        action_data = yaml.safe_load(action_path.read_text(encoding="utf-8"))
        steps = action_data["runs"]["steps"]

        for step in steps:
            run_script = step.get("run") or ""
            # No direct ${{ inputs.* }} or ${{ steps.* }} interpolation inside shell run blocks
            self.assertNotIn("${{ inputs.", run_script, f"Unsafe input interpolation in step {step.get('name')}")
            self.assertNotIn("${{ steps.", run_script, f"Unsafe output interpolation in step {step.get('name')}")
            self.assertNotIn("${{ github.", run_script, f"Unsafe github ctx interpolation in step {step.get('name')}")

        run_step = next(s for s in steps if s.get("id") == "run_planreach")
        self.assertIn("PLAN_PATHS", run_step["env"])
        self.assertIn("INVARIANTS", run_step["env"])
        self.assertIn("FAIL_ON_HIGH", run_step["env"])
        self.assertIn("has_report=true", run_step["run"])
        self.assertIn("has_report=false", run_step["run"])

        comment_step = next(s for s in steps if "PR comment" in (s.get("name") or ""))
        self.assertIn("steps.run_planreach.outputs.has_report == 'true'", comment_step["if"])

    def test_p2_23_regression_edge_cases_default_nacl_and_after_unknown_associations(self) -> None:
        """Issue 23 gap audit: default NACL without vpc_id, after_unknown associations, and default RT same-VPC."""
        # 1. aws_default_network_acl with missing vpc_id -> UNKNOWN for unassociated subnet
        plan_ambig_default_nacl = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {"address": "aws_vpc.v", "type": "aws_vpc", "values": {"id": "vpc-1", "cidr_block": "10.0.0.0/16"}},
                        {"address": "aws_subnet.s", "type": "aws_subnet", "values": {"id": "sub-1", "vpc_id": "vpc-1", "cidr_block": "10.0.1.0/24", "tags": {"Name": "pub-a"}}},
                        {"address": "aws_route_table.rt", "type": "aws_route_table", "values": {"id": "rtb-1", "vpc_id": "vpc-1", "route": [{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-1"}]}},
                        {"address": "aws_route_table_association.rta", "type": "aws_route_table_association", "values": {"route_table_id": "rtb-1", "subnet_id": "sub-1"}},
                        {"address": "aws_default_network_acl.d", "type": "aws_default_network_acl", "values": {"id": "acl-d", "default_network_acl_id": "acl-d", "vpc_id": None, "ingress": [], "egress": []}},
                    ]
                }
            },
        }
        inv = [{"name": "Pub unreachable", "assert": "unreachable", "from": "internet", "to": "subnet:pub-a", "protocol": "tcp", "ports": "443"}]
        rep = analyze_plan_dicts([plan_ambig_default_nacl], invariants=inv)
        self.assertEqual(rep.invariant_results[0].status, "unknown")

        # 2. Same-VPC check with unsupported aws_default_route_table and no explicit RT -> UNKNOWN
        plan_default_rt = {
            "format_version": "1.2",
            "prior_state": {"values": {"root_module": {"resources": []}}},
            "planned_values": {
                "root_module": {
                    "resources": [
                        {"address": "aws_vpc.v", "type": "aws_vpc", "values": {"id": "vpc-1", "cidr_block": "10.0.0.0/16"}},
                        {"address": "aws_subnet.a", "type": "aws_subnet", "values": {"id": "sub-a", "vpc_id": "vpc-1", "cidr_block": "10.0.1.0/24", "tags": {"Name": "sub-a"}}},
                        {"address": "aws_subnet.b", "type": "aws_subnet", "values": {"id": "sub-b", "vpc_id": "vpc-1", "cidr_block": "10.0.2.0/24", "tags": {"Name": "sub-b"}}},
                        {"address": "aws_default_route_table.d", "type": "aws_default_route_table", "values": {"id": "rtb-default"}},
                    ]
                }
            },
        }
        inv_local = [{"name": "A reaches B", "assert": "reachable", "from": "subnet:sub-a", "to": "subnet:sub-b", "protocol": "tcp", "ports": "443"}]
        rep_rt = analyze_plan_dicts([plan_default_rt], invariants=inv_local)
        self.assertEqual(rep_rt.invariant_results[0].status, "unknown")
        self.assertIn("UNSUPPORTED_NETWORK_RESOURCE", {f.code for f in rep_rt.findings})


if __name__ == "__main__":
    unittest.main()
