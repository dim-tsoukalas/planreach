"""Rich terminal formatter with graceful plain-text fallback."""

from __future__ import annotations

import io

from planreach.models.report import PlanReachReport, Severity


def render_terminal(report: PlanReachReport) -> str:
    """Render report to a colored terminal string using Rich (or plain text if unavailable)."""
    try:
        from rich.console import Console
        from rich.panel import Panel
        from rich.table import Table
    except ImportError:
        from planreach.formatters.markdown import render_markdown

        return render_markdown(report, include_cta=False)

    buf = io.StringIO()
    console = Console(file=buf, force_terminal=True, width=110)

    sev_style = {
        Severity.CRITICAL: "bold red",
        Severity.HIGH: "red",
        Severity.MEDIUM: "yellow",
        Severity.LOW: "cyan",
        Severity.INFO: "dim",
    }

    status_txt = (
        "[bold red]FAIL — Blocking Invariant Violations[/bold red]"
        if report.has_blocking_failures
        else "[bold green]PASS — No Blocking Invariant Violations[/bold green]"
    )
    header = (
        f"{status_txt}\n"
        f"Plans: {', '.join(report.plan_files)} | "
        f"Modeled: {report.stats.get('security_groups', 0)} SGs, {report.stats.get('nacls', 0)} NACLs, "
        f"{report.stats.get('subnets', 0)} Subnets | "
        f"Elapsed: {report.elapsed_seconds:.3f}s (offline, zero AWS creds)"
    )
    console.print(Panel(header, title="PlanReach Network Verification", expand=False))

    if report.invariant_results:
        inv_table = Table(title="Segmentation Invariants", show_lines=False)
        inv_table.add_column("Result", style="bold", width=8)
        inv_table.add_column("Severity", width=10)
        inv_table.add_column("Invariant")
        inv_table.add_column("Detail")
        for inv in report.invariant_results:
            if inv.passed:
                res_str = "[green]PASS[/green]"
            elif inv.status == "unknown":
                res_str = "[bold yellow]UNKNOWN[/bold yellow]"
            else:
                res_str = "[bold red]FAIL[/bold red]"
            inv_table.add_row(
                res_str,
                f"[{sev_style[inv.severity]}]{inv.severity.value.upper()}[/]",
                inv.name,
                inv.detail,
            )
        console.print(inv_table)

    if report.connectivity_changes:
        diff_table = Table(title="Effective Connectivity Diff (Before -> After)", show_lines=False)
        diff_table.add_column("Change", style="bold", width=14)
        diff_table.add_column("Source")
        diff_table.add_column("Destination")
        diff_table.add_column("Proto", width=7)
        diff_table.add_column("Ports", width=16)
        for ch in report.connectivity_changes:
            if ch.change_type == "OPENED":
                tag = "[yellow]OPENED[/yellow]"
            elif ch.change_type == "INDETERMINATE":
                tag = "[bold yellow]INDETERMINATE[/bold yellow]"
            else:
                tag = "[bold red]REMOVED[/bold red]"
            diff_table.add_row(tag, ch.source, ch.destination, ch.protocol, ch.ports)
        console.print(diff_table)

    sorted_findings = report.sorted_findings()
    if sorted_findings:
        find_table = Table(title="Policy Conflicts, Stateless Traps & SG Hazards", show_lines=True)
        find_table.add_column("Severity", width=10)
        find_table.add_column("Code", width=28)
        find_table.add_column("Finding & Remediation")
        for f in sorted_findings:
            body = f"[bold]{f.title}[/bold]\n{f.detail}"
            if f.remediation:
                body += f"\n[dim]Fix: {f.remediation}[/dim]"
            find_table.add_row(
                f"[{sev_style[f.severity]}]{f.severity.value.upper()}[/]",
                f.code,
                body,
            )
        console.print(find_table)

    if not report.connectivity_changes and not sorted_findings and not report.invariant_results:
        console.print("[green]No connectivity changes or policy conflicts detected.[/green]")

    return buf.getvalue()
