"""Command-line interface for PlanReach."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from planreach import __version__
from planreach.engine.analyzer import analyze_plan_files
from planreach.engine.nacl_conflicts import analyze_all_nacls
from planreach.engine.reachability import check_path_reachability
from planreach.formatters import render_json, render_markdown, render_terminal
from planreach.mcp_server import run_stdio_server
from planreach.models.report import ReachabilityStatus, Severity
from planreach.parsers.terraform_aws import InvalidTerraformPlanError, load_terraform_plans


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="planreach",
        description=(
            "PlanReach — Offline, deterministic network reachability diffing, shadowed rule "
            "detection, and segmentation invariant verification for Terraform/OpenTofu plans."
        ),
    )
    parser.add_argument("--version", action="version", version=f"planreach {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    # `planreach diff`
    diff_cmd = subparsers.add_parser(
        "diff",
        help="Analyze Terraform plan JSON file(s) for connectivity diffs, conflicts, and invariants.",
    )
    diff_cmd.add_argument(
        "plans",
        nargs="+",
        help="Path(s) to `terraform show -json` plan file(s). Pass multiple files to merge cross-state plans.",
    )
    diff_cmd.add_argument(
        "-i",
        "--invariants",
        default=None,
        help="Path to declarative YAML segmentation invariants file (e.g., planreach.yaml).",
    )
    diff_cmd.add_argument(
        "-f",
        "--format",
        choices=("terminal", "markdown", "json"),
        default="terminal",
        help="Output format (default: terminal).",
    )
    diff_cmd.add_argument(
        "-o",
        "--output",
        default=None,
        help="Optional file path to write formatted output.",
    )
    diff_cmd.add_argument(
        "--fail-on-high",
        action="store_true",
        help="Exit with code 1 if any CRITICAL or HIGH policy conflict/trap finding is detected.",
    )
    diff_cmd.add_argument(
        "--no-cta",
        action="store_true",
        help="Omit Team Cloud footer link in Markdown output.",
    )

    # `planreach check`
    check_cmd = subparsers.add_parser(
        "check",
        help="Query exact reachability between two endpoints in planned network state.",
    )
    check_cmd.add_argument("plans", nargs="+", help="Path(s) to Terraform plan JSON file(s).")
    check_cmd.add_argument("--from", dest="source", required=True, help="Source ('internet', CIDR, or SG selector).")
    check_cmd.add_argument("--to", dest="destination", required=True, help="Destination SG selector.")
    check_cmd.add_argument("--protocol", default="tcp", help="Protocol: tcp, udp, icmp, all (default: tcp).")
    check_cmd.add_argument("--ports", default="all", help="Port or range e.g. '443', '8080', '5432' (default: all).")
    check_cmd.add_argument("--json", dest="as_json", action="store_true", help="Output result as JSON.")

    # `planreach mcp`
    subparsers.add_parser(
        "mcp",
        help="Start stdio Model Context Protocol (MCP) server for Claude Code / Cursor / AI agents.",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "mcp":
        run_stdio_server()
        return 0

    if args.command == "check":
        try:
            parsed = load_terraform_plans(args.plans)
        except (InvalidTerraformPlanError, FileNotFoundError, json.JSONDecodeError, ValueError) as exc:
            sys.stderr.write(f"PlanReach input error: {exc}\n")
            return 4
        after_nacls, _ = analyze_all_nacls(parsed.after)
        res = check_path_reachability(
            parsed.after,
            after_nacls,
            src=args.source,
            dst=args.destination,
            protocol=args.protocol,
            ports=args.ports,
        )
        if args.as_json:
            print(
                json.dumps(
                    {
                        "status": res.status.value,
                        "reachable": res.reachable,
                        "source": args.source,
                        "destination": args.destination,
                        "protocol": args.protocol,
                        "ports": args.ports,
                        "allowed_space": res.allowed_space.format_summary(),
                        "reason": res.reason,
                    },
                    indent=2,
                )
            )
        else:
            status_label = {
                ReachabilityStatus.REACHABLE: "REACHABLE",
                ReachabilityStatus.UNREACHABLE: "BLOCKED",
                ReachabilityStatus.UNKNOWN: "UNKNOWN",
            }[res.status]
            print(f"[{status_label}] {res.reason}")
        if res.status == ReachabilityStatus.REACHABLE:
            return 0
        if res.status == ReachabilityStatus.UNREACHABLE:
            return 2
        return 3

    if args.command == "diff":
        try:
            report = analyze_plan_files(plan_paths=args.plans, invariants_path=args.invariants)
        except (InvalidTerraformPlanError, FileNotFoundError, json.JSONDecodeError, ValueError) as exc:
            sys.stderr.write(f"PlanReach input error: {exc}\n")
            return 4
        if args.format == "markdown":
            rendered = render_markdown(report, include_cta=not args.no_cta)
        elif args.format == "json":
            rendered = render_json(report)
        else:
            rendered = render_terminal(report)

        if args.output:
            Path(args.output).write_text(rendered, encoding="utf-8")
        else:
            sys.stdout.write(rendered)

        if report.has_blocking_failures:
            return 1
        if args.fail_on_high and any(
            f.severity in (Severity.CRITICAL, Severity.HIGH) for f in report.findings
        ):
            return 1
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
