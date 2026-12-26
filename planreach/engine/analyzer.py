"""Top-level verification pipeline orchestrator."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from planreach.engine.invariants import evaluate_invariants, load_invariants_yaml
from planreach.engine.nacl_conflicts import analyze_all_nacls
from planreach.engine.reachability import compute_connectivity_diff
from planreach.engine.sg_hazards import analyze_sg_hazards
from planreach.models.report import PlanReachReport
from planreach.parsers.terraform_aws import load_terraform_plans, parse_plan_dicts


def analyze_plan_dicts(
    plans: list[dict[str, Any]],
    plan_labels: list[str] | None = None,
    invariants: list[dict[str, Any]] | None = None,
    fail_on_high: bool = False,
) -> PlanReachReport:
    """Run all PlanReach deterministic verification engines on parsed Terraform plan dicts."""
    t0 = time.perf_counter()
    parsed = parse_plan_dicts(plans, plan_labels=plan_labels)

    before_nacls, _ = analyze_all_nacls(parsed.before)
    after_nacls, nacl_findings = analyze_all_nacls(parsed.after)
    sg_findings = analyze_sg_hazards(parsed.before, parsed.after)
    all_findings = [*nacl_findings, *sg_findings]

    conn_changes = compute_connectivity_diff(
        parsed.before, parsed.after, before_nacls, after_nacls
    )

    inv_results = (
        evaluate_invariants(invariants, parsed.after, after_nacls, all_findings)
        if invariants
        else []
    )

    elapsed = time.perf_counter() - t0
    return PlanReachReport(
        plan_files=plan_labels or ["<in-memory>"],
        elapsed_seconds=elapsed,
        connectivity_changes=conn_changes,
        findings=all_findings,
        invariant_results=inv_results,
        fail_on_high=fail_on_high,
        stats={
            "vpcs": len(parsed.after.vpcs),
            "subnets": len(parsed.after.subnets),
            "security_groups": len(parsed.after.security_groups),
            "nacls": len(parsed.after.nacls),
            "route_tables": len(parsed.after.route_tables),
            "opened_paths": sum(1 for c in conn_changes if c.change_type == "OPENED"),
            "removed_paths": sum(1 for c in conn_changes if c.change_type == "REMOVED"),
            "indeterminate_paths": sum(1 for c in conn_changes if c.change_type == "INDETERMINATE"),
            "findings": len(all_findings),
            "invariants_passed": sum(1 for r in inv_results if r.passed),
            "invariants_failed": sum(1 for r in inv_results if not r.passed),
        },
    )


def analyze_plan_files(
    plan_paths: list[str | Path],
    invariants_path: str | Path | None = None,
    fail_on_high: bool = False,
) -> PlanReachReport:
    """Load Terraform plan JSON file(s) and optional invariants YAML, then run full verification."""
    t0 = time.perf_counter()
    parsed = load_terraform_plans(plan_paths)

    before_nacls, _ = analyze_all_nacls(parsed.before)
    after_nacls, nacl_findings = analyze_all_nacls(parsed.after)
    sg_findings = analyze_sg_hazards(parsed.before, parsed.after)
    all_findings = [*nacl_findings, *sg_findings]

    conn_changes = compute_connectivity_diff(
        parsed.before, parsed.after, before_nacls, after_nacls
    )

    inv_defs = load_invariants_yaml(invariants_path) if invariants_path else []
    inv_results = (
        evaluate_invariants(inv_defs, parsed.after, after_nacls, all_findings)
        if inv_defs
        else []
    )

    elapsed = time.perf_counter() - t0
    return PlanReachReport(
        plan_files=[str(p) for p in plan_paths],
        elapsed_seconds=elapsed,
        connectivity_changes=conn_changes,
        findings=all_findings,
        invariant_results=inv_results,
        fail_on_high=fail_on_high,
        stats={
            "vpcs": len(parsed.after.vpcs),
            "subnets": len(parsed.after.subnets),
            "security_groups": len(parsed.after.security_groups),
            "nacls": len(parsed.after.nacls),
            "route_tables": len(parsed.after.route_tables),
            "opened_paths": sum(1 for c in conn_changes if c.change_type == "OPENED"),
            "removed_paths": sum(1 for c in conn_changes if c.change_type == "REMOVED"),
            "indeterminate_paths": sum(1 for c in conn_changes if c.change_type == "INDETERMINATE"),
            "findings": len(all_findings),
            "invariants_passed": sum(1 for r in inv_results if r.passed),
            "invariants_failed": sum(1 for r in inv_results if not r.passed),
        },
    )
