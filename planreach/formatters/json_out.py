"""Machine-readable JSON formatter."""

from __future__ import annotations

import json

from planreach.models.report import PlanReachReport


def render_json(report: PlanReachReport, indent: int = 2) -> str:
    return json.dumps(report.to_dict(), indent=indent) + "\n"
