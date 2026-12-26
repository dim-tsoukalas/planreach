"""Structured verification report models for CLI, Markdown PR comments, JSON, and MCP."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ReachabilityStatus(str, Enum):
    REACHABLE = "reachable"
    UNREACHABLE = "unreachable"
    UNKNOWN = "unknown"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


@dataclass
class Finding:
    code: str
    severity: Severity
    title: str
    detail: str
    resource: str
    remediation: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity.value,
            "title": self.title,
            "detail": self.detail,
            "resource": self.resource,
            "remediation": self.remediation,
            "metadata": self.metadata,
        }


@dataclass
class ConnectivityChange:
    change_type: str  # "OPENED", "REMOVED", or "INDETERMINATE"
    source: str
    destination: str
    protocol: str
    ports: str
    reason: str
    severity: Severity = Severity.INFO

    def to_dict(self) -> dict[str, Any]:
        return {
            "change_type": self.change_type,
            "source": self.source,
            "destination": self.destination,
            "protocol": self.protocol,
            "ports": self.ports,
            "reason": self.reason,
            "severity": self.severity.value,
        }


@dataclass
class InvariantResult:
    name: str
    assertion: str
    passed: bool
    severity: Severity
    detail: str
    status: str = "passed"  # "passed", "failed", or "unknown"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "assertion": self.assertion,
            "passed": self.passed,
            "status": self.status,
            "severity": self.severity.value,
            "detail": self.detail,
        }


@dataclass
class PlanReachReport:
    plan_files: list[str]
    elapsed_seconds: float
    connectivity_changes: list[ConnectivityChange] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    invariant_results: list[InvariantResult] = field(default_factory=list)
    stats: dict[str, int] = field(default_factory=dict)
    fail_on_high: bool = False

    @property
    def failed_invariants(self) -> list[InvariantResult]:
        return [r for r in self.invariant_results if not r.passed]

    @property
    def has_invariant_failures(self) -> bool:
        return any(
            (not r.passed) and (r.status == "unknown" or r.severity in (Severity.CRITICAL, Severity.HIGH))
            for r in self.invariant_results
        )

    @property
    def has_high_severity_issues(self) -> bool:
        return any(
            f.severity in (Severity.CRITICAL, Severity.HIGH) for f in self.findings
        ) or any(
            c.severity in (Severity.CRITICAL, Severity.HIGH) for c in self.connectivity_changes
        )

    @property
    def has_blocking_failures(self) -> bool:
        return self.has_invariant_failures or (self.fail_on_high and self.has_high_severity_issues)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEVERITY_ORDER[f.severity], f.code, f.resource))

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan_files": self.plan_files,
            "elapsed_seconds": round(self.elapsed_seconds, 4),
            "fail_on_high": self.fail_on_high,
            "has_blocking_failures": self.has_blocking_failures,
            "stats": self.stats,
            "invariant_results": [r.to_dict() for r in self.invariant_results],
            "connectivity_changes": [c.to_dict() for c in self.connectivity_changes],
            "findings": [f.to_dict() for f in self.sorted_findings()],
        }
