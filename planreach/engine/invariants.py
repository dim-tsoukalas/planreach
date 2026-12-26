"""Declarative YAML segmentation invariant evaluator (`planreach.yaml`)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from planreach.engine.nacl_conflicts import EffectiveNACL
from planreach.engine.reachability import check_path_reachability
from planreach.models.network import NetworkSnapshot
from planreach.models.report import Finding, InvariantResult, ReachabilityStatus, Severity


_ALLOWED_TOP_LEVEL_KEYS: frozenset[str] = frozenset({"version", "invariants"})
_COMMON_INVARIANT_KEYS: frozenset[str] = frozenset({"name", "assert", "severity"})
_PATH_INVARIANT_KEYS: frozenset[str] = _COMMON_INVARIANT_KEYS | frozenset(
    {"from", "to", "protocol", "ports"}
)
_GLOBAL_ASSERTIONS: frozenset[str] = frozenset(
    {"no_shadowed_rules", "no_stateless_traps", "no_sg_inline_conflicts"}
)
_VALID_SEVERITIES: frozenset[str] = frozenset(s.value for s in Severity)


def _validate_invariant_entry(inv: Any, idx: int) -> str | None:
    """Strictly validate a single invariant dict, rejecting misspelled/unknown keys and invalid severity."""
    if not isinstance(inv, dict):
        return f"Invariant #{idx} must be a YAML mapping/object."

    assertion_raw = inv.get("assert")
    if not isinstance(assertion_raw, str) or not assertion_raw.strip():
        return f"Invariant #{idx} is missing required string field `assert`."
    assertion = assertion_raw.strip().lower()

    if assertion in ("unreachable", "reachable"):
        allowed = _PATH_INVARIANT_KEYS
    elif assertion in _GLOBAL_ASSERTIONS:
        allowed = _COMMON_INVARIANT_KEYS
    else:
        return (
            f"Unsupported invariant assertion `{assertion_raw}` "
            f"(expected one of: reachable, unreachable, {', '.join(sorted(_GLOBAL_ASSERTIONS))})."
        )

    unknown_keys = sorted(str(k) for k in inv.keys() if k not in allowed)
    if unknown_keys:
        return (
            f"Unknown or misspelled invariant key(s): {', '.join(f'`{k}`' for k in unknown_keys)}. "
            f"Allowed keys for `{assertion}`: {', '.join(sorted(allowed))}."
        )

    if "severity" in inv and inv["severity"] is not None:
        sev_str = str(inv["severity"]).strip().lower()
        if sev_str not in _VALID_SEVERITIES:
            return (
                f"Invalid severity `{inv['severity']}` "
                f"(expected one of: {', '.join(sorted(_VALID_SEVERITIES))})."
            )

    if assertion in ("unreachable", "reachable"):
        if not str(inv.get("from") or "").strip() or not str(inv.get("to") or "").strip():
            return f"Invariant `{assertion}` requires non-empty `from` and `to` fields."

    return None


def load_invariants_yaml(path: str | Path) -> list[dict[str, Any]]:
    """Load and strictly validate invariant definitions from a YAML file."""
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Invariants file not found: {file_path}")
    with file_path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict) or not isinstance(data.get("invariants"), list):
        raise ValueError(f"Invalid invariants YAML format in {file_path}: expected top-level 'invariants:' list.")
    unknown_top = sorted(str(k) for k in data.keys() if k not in _ALLOWED_TOP_LEVEL_KEYS)
    if unknown_top:
        raise ValueError(
            f"Invalid invariants YAML in {file_path}: unknown top-level key(s): {', '.join(unknown_top)}."
        )
    for idx, inv in enumerate(data["invariants"], start=1):
        err = _validate_invariant_entry(inv, idx)
        if err is not None:
            raise ValueError(f"Invalid invariants YAML in {file_path}: {err}")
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
        name = str(inv.get("name") or f"Invariant #{idx}") if isinstance(inv, dict) else f"Invariant #{idx}"
        schema_err = _validate_invariant_entry(inv, idx)
        if schema_err is not None:
            results.append(
                InvariantResult(
                    name=name,
                    assertion=str(inv.get("assert") or "invalid") if isinstance(inv, dict) else "invalid",
                    passed=False,
                    status="unknown",
                    severity=Severity.CRITICAL,
                    detail=f"Schema validation error: {schema_err}",
                )
            )
            continue

        assertion = str(inv.get("assert") or "").strip().lower()
        sev_raw = str(inv.get("severity") or "critical").strip().lower()
        severity = Severity(sev_raw)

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
