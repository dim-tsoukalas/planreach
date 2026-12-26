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


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """YAML SafeLoader that rejects duplicate mapping keys instead of silently overwriting."""


def _construct_mapping_no_duplicates(
    loader: _UniqueKeySafeLoader, node: yaml.MappingNode, deep: bool = False
) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            line = key_node.start_mark.line + 1
            raise ValueError(f"Duplicate YAML key `{key}` at line {line}.")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeySafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping_no_duplicates,
)


def load_invariants_yaml(path: str | Path) -> list[dict[str, Any]]:
    """Load and strictly validate invariant definitions from a YAML file."""
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Invariants file not found: {file_path}")
    with file_path.open("r", encoding="utf-8") as fh:
        try:
            data = yaml.load(fh, Loader=_UniqueKeySafeLoader)
        except yaml.YAMLError as exc:
            raise ValueError(f"Invalid YAML syntax in {file_path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("invariants"), list):
        raise ValueError(f"Invalid invariants YAML format in {file_path}: expected top-level 'invariants:' list.")
    if len(data["invariants"]) == 0:
        raise ValueError(
            f"Invalid invariants YAML in {file_path}: `invariants` list is empty (must contain at least one assertion)."
        )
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
            unknown_nacls = sorted(
                addr
                for addr, nacl in after_snapshot.nacls.items()
                if (nacl.unknown_fields - {"subnet_ids"})
            )
            unresolved_nacl_rules = list(after_snapshot.unresolved_nacl_rules)
            if shadowed:
                results.append(
                    InvariantResult(
                        name=name,
                        assertion=assertion,
                        passed=False,
                        status="failed",
                        severity=severity,
                        detail=(
                            f"Detected {len(shadowed)} shadowed/contradictory NACL rule finding(s): "
                            + ", ".join(f.title for f in shadowed[:3])
                        ),
                    )
                )
            elif unknown_nacls or unresolved_nacl_rules:
                sources = [*unknown_nacls, *unresolved_nacl_rules]
                results.append(
                    InvariantResult(
                        name=name,
                        assertion=assertion,
                        passed=False,
                        status="unknown",
                        severity=severity,
                        detail=(
                            f"Indeterminate (`UNKNOWN`) for `no_shadowed_rules`: NACL policy contains "
                            f"plan-time unknown or unresolved rule(s) on `{', '.join(sources[:3])}`. "
                            f"Failing closed."
                        ),
                    )
                )
            else:
                results.append(
                    InvariantResult(
                        name=name,
                        assertion=assertion,
                        passed=True,
                        status="passed",
                        severity=severity,
                        detail="No shadowed NACL rules detected.",
                    )
                )

        elif assertion == "no_stateless_traps":
            traps = [f for f in findings if f.code == "NACL_STATELESS_RETURN_TRAP"]
            unknown_nacls = sorted(
                addr
                for addr, nacl in after_snapshot.nacls.items()
                if (nacl.unknown_fields - {"subnet_ids"})
            )
            unresolved_nacl_rules = list(after_snapshot.unresolved_nacl_rules)
            if traps:
                results.append(
                    InvariantResult(
                        name=name,
                        assertion=assertion,
                        passed=False,
                        status="failed",
                        severity=severity,
                        detail=(
                            f"Detected {len(traps)} stateless NACL return-port trap(s): "
                            + ", ".join(f.title for f in traps[:3])
                        ),
                    )
                )
            elif unknown_nacls or unresolved_nacl_rules:
                sources = [*unknown_nacls, *unresolved_nacl_rules]
                results.append(
                    InvariantResult(
                        name=name,
                        assertion=assertion,
                        passed=False,
                        status="unknown",
                        severity=severity,
                        detail=(
                            f"Indeterminate (`UNKNOWN`) for `no_stateless_traps`: NACL policy contains "
                            f"plan-time unknown or unresolved rule(s) on `{', '.join(sources[:3])}`. "
                            f"Failing closed."
                        ),
                    )
                )
            else:
                results.append(
                    InvariantResult(
                        name=name,
                        assertion=assertion,
                        passed=True,
                        status="passed",
                        severity=severity,
                        detail="No stateless NACL return-traffic traps detected.",
                    )
                )

        elif assertion == "no_sg_inline_conflicts":
            conflicts = [f for f in findings if f.code == "SG_INLINE_STANDALONE_CONFLICT"]
            if conflicts:
                results.append(
                    InvariantResult(
                        name=name,
                        assertion=assertion,
                        passed=False,
                        status="failed",
                        severity=severity,
                        detail=f"Detected {len(conflicts)} SG inline/standalone conflict(s).",
                    )
                )
            elif after_snapshot.unresolved_sg_rules:
                addrs = [addr for addr, _ in after_snapshot.unresolved_sg_rules]
                results.append(
                    InvariantResult(
                        name=name,
                        assertion=assertion,
                        passed=False,
                        status="unknown",
                        severity=severity,
                        detail=(
                            f"Indeterminate (`UNKNOWN`) for `no_sg_inline_conflicts`: standalone SG rule(s) "
                            f"`{', '.join(addrs[:3])}` have unresolvable `security_group_id`. Failing closed."
                        ),
                    )
                )
            else:
                results.append(
                    InvariantResult(
                        name=name,
                        assertion=assertion,
                        passed=True,
                        status="passed",
                        severity=severity,
                        detail="No inline vs. standalone Security Group conflicts detected.",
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
