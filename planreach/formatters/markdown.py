"""GitHub / GitLab Pull Request Markdown comment formatter."""

from __future__ import annotations

from planreach.models.report import PlanReachReport, Severity

PR_COMMENT_MARKER = "<!-- planreach-report -->"


def _status_badge(ok: bool, warn: bool = False) -> str:
    if not ok:
        return "FAIL"
    if warn:
        return "WARN"
    return "PASS"


def render_markdown(report: PlanReachReport, include_cta: bool = True) -> str:
    """Render a scannable PR Markdown report suitable for GitHub Actions / GitLab CI."""
    lines: list[str] = [PR_COMMENT_MARKER, "## PlanReach — Network Impact & Conflict Report", ""]

    failed_inv = report.failed_invariants
    passed_inv = [r for r in report.invariant_results if r.passed]
    high_or_crit_findings = [
        f for f in report.findings if f.severity in (Severity.CRITICAL, Severity.HIGH)
    ]

    # Summary Table
    lines.append("| Status | Check | Summary |")
    lines.append("| :--- | :--- | :--- |")

    if report.invariant_results:
        inv_status = _status_badge(ok=len(failed_inv) == 0)
        inv_summary = (
            f"{len(failed_inv)} failed, {len(passed_inv)} passed"
            if failed_inv
            else f"All {len(passed_inv)} invariant(s) passed"
        )
        lines.append(f"| **{inv_status}** | Segmentation Invariants | {inv_summary} |")

    opened_n = report.stats.get("opened_paths", 0)
    removed_n = report.stats.get("removed_paths", 0)
    indet_n = report.stats.get("indeterminate_paths", 0)
    conn_status = _status_badge(ok=True, warn=(opened_n > 0 or removed_n > 0 or indet_n > 0))
    if opened_n or removed_n or indet_n:
        parts = [f"+{opened_n} opened path(s)", f"-{removed_n} removed path(s)"]
        if indet_n:
            parts.append(f"?{indet_n} indeterminate path(s)")
        conn_summary = ", ".join(parts)
    else:
        conn_summary = "No effective connectivity changes"
    lines.append(f"| **{conn_status}** | Connectivity Diff | {conn_summary} |")

    conf_status = _status_badge(
        ok=len([f for f in high_or_crit_findings if f.severity == Severity.CRITICAL]) == 0,
        warn=len(report.findings) > 0,
    )
    conf_summary = (
        f"{len(report.findings)} finding(s) ({len(high_or_crit_findings)} critical/high)"
        if report.findings
        else "No shadowed rules, stateless traps, or SG hazards"
    )
    lines.append(f"| **{conf_status}** | Policy Conflicts & Traps | {conf_summary} |")
    lines.append("")

    # Failed / Unknown Invariants
    if failed_inv:
        lines.append("### Invariant Violations")
        for inv in failed_inv:
            outcome = "UNKNOWN (FAIL-CLOSED)" if inv.status == "unknown" else "FAILED"
            lines.append(f"- **[{inv.severity.value.upper()}] `{inv.name}` {outcome}**")
            lines.append(f"  - {inv.detail}")
        lines.append("")

    # Connectivity Diff Table
    if report.connectivity_changes:
        lines.append("### Effective Connectivity Diff (Before -> After)")
        lines.append("| Change | Source | Destination | Protocol | Ports | Reason |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for ch in report.connectivity_changes:
            lines.append(
                f"| **{ch.change_type}** | `{ch.source}` | `{ch.destination}` "
                f"| `{ch.protocol}` | `{ch.ports}` | {ch.reason} |"
            )
        lines.append("")

    # Findings
    sorted_findings = report.sorted_findings()
    if sorted_findings:
        lines.append("### Policy Conflicts, Stateless Traps & SG Hazards")
        for f in sorted_findings:
            lines.append(f"- **[{f.severity.value.upper()}] {f.title}** (`{f.code}`)")
            lines.append(f"  - {f.detail}")
            if f.remediation:
                lines.append(f"  - *Fix:* {f.remediation}")
        lines.append("")

    # Passed invariants collapsed
    if passed_inv and failed_inv:
        lines.append("<details><summary>Passed Invariants</summary>")
        lines.append("")
        for inv in passed_inv:
            lines.append(f"- [PASS] `{inv.name}` — {inv.detail}")
        lines.append("")
        lines.append("</details>")
        lines.append("")

    lines.append("---")
    footer = (
        f"*Verified offline in {report.elapsed_seconds:.3f}s with zero AWS credentials via "
        f"[PlanReach](https://github.com/dim-tsoukalas/planreach) "
        f"(modeled {report.stats.get('security_groups', 0)} SGs, {report.stats.get('nacls', 0)} NACLs)*"
    )
    if include_cta:
        footer += (
            " · *Need multi-repo invariants, Slack alerts & SOC 2 / PCI-DSS PR audit logs? "
            "[Join Team Cloud Early Access (€149/mo)](https://dim-tsoukalas.github.io/planreach/#waitlist)*"
        )
    lines.append(footer)
    return "\n".join(lines) + "\n"
