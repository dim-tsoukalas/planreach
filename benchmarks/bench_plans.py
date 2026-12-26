"""Reproducible zero-dependency performance benchmark for PlanReach across realistic AWS plan sizes.

Run from the repository root:
    PYTHONPATH=. python3 benchmarks/bench_plans.py
"""

from __future__ import annotations

import statistics
import time
from typing import Any

from planreach.engine.analyzer import analyze_plan_dicts


def generate_synthetic_aws_plan(
    num_sgs: int,
    num_nacls: int,
    num_subnets: int,
    rules_per_sg: int = 4,
    rules_per_nacl: int = 6,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Build a realistic multi-tier before/after AWS VPC Terraform plan JSON dict."""
    before_res: list[dict[str, Any]] = [
        {"address": "aws_vpc.main", "type": "aws_vpc", "values": {"id": "vpc-bench", "cidr_block": "10.0.0.0/16"}},
        {"address": "aws_internet_gateway.igw", "type": "aws_internet_gateway", "values": {"id": "igw-bench", "vpc_id": "vpc-bench"}},
        {
            "address": "aws_route_table.pub",
            "type": "aws_route_table",
            "values": {"id": "rtb-pub", "vpc_id": "vpc-bench", "route": [{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-bench"}]},
        },
        {
            "address": "aws_route_table.priv",
            "type": "aws_route_table",
            "values": {"id": "rtb-priv", "vpc_id": "vpc-bench", "route": [{"cidr_block": "0.0.0.0/0", "nat_gateway_id": "nat-bench"}]},
        },
    ]

    for i in range(num_subnets):
        sub_id = f"subnet-{i:04d}"
        before_res.append(
            {
                "address": f"aws_subnet.sub_{i}",
                "type": "aws_subnet",
                "values": {
                    "id": sub_id,
                    "vpc_id": "vpc-bench",
                    "cidr_block": f"10.0.{i}.0/24",
                    "tags": {"Name": f"tier-sub-{i}"},
                },
            }
        )
        rt_id = "rtb-pub" if i % 4 == 0 else "rtb-priv"
        before_res.append(
            {
                "address": f"aws_route_table_association.rta_{i}",
                "type": "aws_route_table_association",
                "values": {"route_table_id": rt_id, "subnet_id": sub_id},
            }
        )

    for i in range(num_nacls):
        nacl_id = f"acl-{i:04d}"
        sub_slice = [f"subnet-{j:04d}" for j in range(i, num_subnets, max(1, num_nacls))]
        ingress = [
            {
                "rule_no": 100 + r * 10,
                "protocol": "tcp",
                "action": "allow",
                "cidr_block": f"10.0.{r % 250}.0/24",
                "from_port": 8000 + r,
                "to_port": 8000 + r,
            }
            for r in range(rules_per_nacl)
        ]
        egress = [
            {
                "rule_no": 100,
                "protocol": "tcp",
                "action": "allow",
                "cidr_block": "0.0.0.0/0",
                "from_port": 1024,
                "to_port": 65535,
            }
        ]
        before_res.append(
            {
                "address": f"aws_network_acl.nacl_{i}",
                "type": "aws_network_acl",
                "values": {
                    "id": nacl_id,
                    "vpc_id": "vpc-bench",
                    "subnet_ids": sub_slice,
                    "ingress": ingress,
                    "egress": egress,
                },
            }
        )

    for i in range(num_sgs):
        sg_id = f"sg-{i:04d}"
        before_res.append(
            {
                "address": f"aws_security_group.sg_{i}",
                "type": "aws_security_group",
                "values": {"id": sg_id, "name": f"svc-{i}", "vpc_id": "vpc-bench", "ingress": [], "egress": []},
            }
        )
        before_res.append(
            {
                "address": f"aws_vpc_security_group_egress_rule.out_{i}",
                "type": "aws_vpc_security_group_egress_rule",
                "values": {
                    "security_group_id": sg_id,
                    "ip_protocol": "-1",
                    "from_port": None,
                    "to_port": None,
                    "cidr_ipv4": "0.0.0.0/0",
                },
            }
        )
        for r in range(rules_per_sg):
            peer_idx = (i + r + 1) % num_sgs
            before_res.append(
                {
                    "address": f"aws_vpc_security_group_ingress_rule.in_{i}_{r}",
                    "type": "aws_vpc_security_group_ingress_rule",
                    "values": {
                        "security_group_id": sg_id,
                        "ip_protocol": "tcp",
                        "from_port": 8000 + r,
                        "to_port": 8000 + r,
                        "referenced_security_group_id": f"sg-{peer_idx:04d}",
                    },
                }
            )

    # Planned ('after') mutates one SG rule and adds a public rule to exercise the diff engine
    after_res = list(before_res[:-1])
    after_res.append(
        {
            "address": "aws_vpc_security_group_ingress_rule.new_public",
            "type": "aws_vpc_security_group_ingress_rule",
            "values": {
                "security_group_id": "sg-0000",
                "ip_protocol": "tcp",
                "from_port": 443,
                "to_port": 443,
                "cidr_ipv4": "0.0.0.0/0",
            },
        }
    )

    plan = {
        "format_version": "1.2",
        "prior_state": {"values": {"root_module": {"resources": before_res}}},
        "planned_values": {"root_module": {"resources": after_res}},
    }
    invariants = [
        {"name": "DB isolated", "assert": "unreachable", "from": "internet", "to": f"sg:svc-{num_sgs - 1}", "protocol": "tcp", "ports": "5432"},
        {"name": "Service chain", "assert": "reachable", "from": "sg:svc-1", "to": "sg:svc-0", "protocol": "tcp", "ports": "8000"},
        {"name": "No shadowed NACLs", "assert": "no_shadowed_rules", "severity": "high"},
        {"name": "No stateless traps", "assert": "no_stateless_traps", "severity": "high"},
    ]
    return plan, invariants


def run_benchmarks(iterations: int = 5) -> None:
    scenarios = [
        ("Small  (10 SGs, 2 NACLs, 4 Subnets)", 10, 2, 4),
        ("Medium (50 SGs, 10 NACLs, 16 Subnets)", 50, 10, 16),
        ("Large  (200 SGs, 40 NACLs, 50 Subnets)", 200, 40, 50),
    ]
    print(f"PlanReach Benchmark ({iterations} runs per scenario)")
    print("-" * 74)
    print(f"{'Scenario':<42} {'Min (ms)':>9} {'Median (ms)':>12} {'Max (ms)':>9}")
    print("-" * 74)
    for label, n_sgs, n_nacls, n_subs in scenarios:
        plan, invs = generate_synthetic_aws_plan(n_sgs, n_nacls, n_subs)
        # Warmup
        analyze_plan_dicts([plan], invariants=invs)
        samples_ms: list[float] = []
        for _ in range(iterations):
            t0 = time.perf_counter()
            analyze_plan_dicts([plan], invariants=invs)
            samples_ms.append((time.perf_counter() - t0) * 1000.0)
        print(
            f"{label:<42} {min(samples_ms):>9.1f} {statistics.median(samples_ms):>12.1f} {max(samples_ms):>9.1f}"
        )


if __name__ == "__main__":
    run_benchmarks()
