"""Declarative YAML segmentation invariant evaluator (`planreach.yaml`)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from planreach.engine.nacl_conflicts import EffectiveNACL
from planreach.engine.reachability import check_path_reachability
from planreach.models.network import NetworkSnapshot
from planreach.models.report import Finding, InvariantResult, ReachabilityStatus, Severity


def load_invariants_yaml(path: str | Path) -> list[dict[str, Any]]:
    """Load invariant definitions from a YAML file."""
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Invariants file not found: {file_path}")
    with file_path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict) or not isinstance(data.get("invariants"), list):
        raise ValueError(f"Invalid invariants YAML format in {file_path}: expected top-level 'invariants:' list.")
    return data["invariants"]


def evaluate_invariants(
    invariants: list[dict[str, Any]],
    after_snapshot: NetworkSnapshot,
    after_nacls: dict[str, EffectiveNACL],
    findings: list[Finding],
) -> list[InvariantResult]:
    """Evaluate all declarative invariants against the planned ('after') network state."""
    results: list[InvariantResult] = []

    for idx, inv in enumerate(invariants, start=1):
        name = str(inv.get("name") or f"Invariant #{idx}")
        assertion = str(inv.get("assert") or "").strip().lower()
        sev_raw = str(inv.get("severity") or "critical").strip().lower()
        try:
            severity = Severity(sev_raw)
        except ValueError:
            severity = Severity.CRITICAL

        if assertion in ("unreachable", "reachable"):
            src = str(inv.get("from") or "")
            dst = str(inv.get("to") or "")
            proto = str(inv.get("protocol") or "tcp")
            ports = inv.get("ports")

            res = check_path_reachability(
                after_snapshot, after_nacls, src=src, dst=dst, protocol=proto, ports=ports
            )
            expected_word = "UNREACHABLE" if assertion == "unreachable" else "REACHABLE"

            if res.status == ReachabilityStatus.UNKNOWN:
                # Fail closed: unresolved or ambiguous endpoints NEVER satisfy a security invariant
                results.append(
                    InvariantResult(
                        name=name,
                        assertion=assertion,
                        passed=False,
                        status="unknown",
                        severity=severity,
                        detail=(
                            f"Indeterminate (`UNKNOWN`) for `{src}` -> `{dst}` ({proto}/{ports or 'all'}): "
                            f"{res.reason} Failing closed so typos or missing states never silently pass."
                        ),
                    )
                )
            else:
                passed = (
                    (res.status == ReachabilityStatus.UNREACHABLE)
                    if assertion == "unreachable"
                    else (res.status == ReachabilityStatus.REACHABLE)
                )
                actual_word = "REACHABLE" if res.status == ReachabilityStatus.REACHABLE else "BLOCKED"
                detail = (
                    f"Expected `{src}` -> `{dst}` ({proto}/{ports or 'all'}) **{expected_word}**; "
                    f"Actual: **{actual_word}**. {res.reason}"
                )
                results.append(
                    InvariantResult(
                        name=name,
                        assertion=assertion,
                        passed=passed,
                        status="passed" if passed else "failed",
                        severity=severity,
                        detail=detail,
                    )
                )

        elif assertion == "no_shadowed_rules":
            shadowed = [
                f
                for f in findings
                if f.code in ("NACL_SHADOWED_CONTRADICTION", "NACL_PARTIALLY_SHADOWED")
            ]
            passed = len(shadowed) == 0
            detail = (
                "No shadowed NACL rules detected."
                if passed
                else f"Detected {len(shadowed)} shadowed/contradictory NACL rule finding(s): "
                + ", ".join(f.title for f in shadowed[:3])
            )
            results.append(
                InvariantResult(
                    name=name,
                    assertion=assertion,
                    passed=passed,
                    status="passed" if passed else "failed",
                    severity=severity,
                    detail=detail,
                )
            )

        elif assertion == "no_stateless_traps":
            traps = [f for f in findings if f.code == "NACL_STATELESS_RETURN_TRAP"]
            passed = len(traps) == 0
            detail = (
                "No stateless NACL return-traffic traps detected."
                if passed
                else f"Detected {len(traps)} stateless NACL return-port trap(s): "
                + ", ".join(f.title for f in traps[:3])
            )
            results.append(
                InvariantResult(
                    name=name,
                    assertion=assertion,
                    passed=passed,
                    status="passed" if passed else "failed",
                    severity=severity,
                    detail=detail,
                )
            )

        elif assertion == "no_sg_inline_conflicts":
            conflicts = [f for f in findings if f.code == "SG_INLINE_STANDALONE_CONFLICT"]
            passed = len(conflicts) == 0
            detail = (
                "No inline vs. standalone Security Group conflicts detected."
                if passed
                else f"Detected {len(conflicts)} SG inline/standalone conflict(s)."
            )
            results.append(
                InvariantResult(
                    name=name,
                    assertion=assertion,
                    passed=passed,
                    status="passed" if passed else "failed",
                    severity=severity,
                    detail=detail,
                )
            )

        else:
            results.append(
                InvariantResult(
                    name=name,
                    assertion=assertion or "unknown",
                    passed=False,
                    status="unknown",
                    severity=Severity.HIGH,
                    detail=f"Unsupported invariant assertion type: `{assertion}`.",
                )
            )

    return results
