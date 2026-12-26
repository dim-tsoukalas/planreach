"""Zero-dependency JSON-RPC 2.0 stdio MCP server for Claude Code, Cursor, and AI DevOps agents.

Exposes two deterministic verification tools:
  1. `verify_terraform_plan` — full connectivity diff, NACL/SG conflicts, and invariant verification.
  2. `check_reachability` — exact point-to-point reachability query against planned network state.
"""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from planreach import __version__
from planreach.engine.analyzer import analyze_plan_files
from planreach.engine.nacl_conflicts import analyze_all_nacls
from planreach.engine.reachability import check_path_reachability
from planreach.parsers.terraform_aws import load_terraform_plans

PROTOCOL_VERSION = "2024-11-05"

TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "name": "verify_terraform_plan",
        "description": (
            "Deterministically verify AWS networking changes in one or more Terraform/OpenTofu plan JSON files "
            "(`terraform show -json`). Detects newly opened/broken connectivity paths, shadowed or contradictory NACL rules, "
            "stateless return-port traps, inline-vs-standalone Security Group wipe bugs, and declarative YAML segmentation invariants. "
            "Runs 100% offline with zero AWS credentials."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "plan_paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Path(s) to `terraform show -json` plan file(s). Pass multiple paths to merge cross-state plans.",
                },
                "invariants_path": {
                    "type": "string",
                    "description": "Optional path to a `planreach.yaml` segmentation invariants file.",
                },
            },
            "required": ["plan_paths"],
        },
    },
    {
        "name": "check_reachability",
        "description": (
            "Deterministically check whether `source` can reach `destination` on `protocol`/`ports` in the planned "
            "state of Terraform plan JSON file(s), returning an exact allow/block explanation."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "plan_paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Path(s) to `terraform show -json` plan file(s).",
                },
                "source": {
                    "type": "string",
                    "description": "Source endpoint: 'internet', a CIDR (e.g. '10.0.1.0/24'), or Security Group selector (e.g. 'sg:prod-alb' or 'aws_security_group.prod_alb').",
                },
                "destination": {
                    "type": "string",
                    "description": "Destination Security Group selector (e.g. 'sg:prod-db' or 'aws_security_group.prod_db').",
                },
                "protocol": {
                    "type": "string",
                    "default": "tcp",
                    "description": "Protocol: tcp, udp, icmp, or all.",
                },
                "ports": {
                    "type": "string",
                    "default": "all",
                    "description": "Port or port range (e.g. '443', '8080', '5432', '8000-8080', or 'all').",
                },
            },
            "required": ["plan_paths", "source", "destination"],
        },
    },
]


def _handle_tool_call(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "verify_terraform_plan":
        plan_paths = arguments.get("plan_paths")
        if not isinstance(plan_paths, list) or not plan_paths:
            raise ValueError("`plan_paths` must be a non-empty list of file paths.")
        invariants_path = arguments.get("invariants_path")
        report = analyze_plan_files(plan_paths=plan_paths, invariants_path=invariants_path)
        return {
            "content": [{"type": "text", "text": json.dumps(report.to_dict(), indent=2)}],
            "isError": False,
        }

    if name == "check_reachability":
        plan_paths = arguments.get("plan_paths")
        if not isinstance(plan_paths, list) or not plan_paths:
            raise ValueError("`plan_paths` must be a non-empty list of file paths.")
        src = str(arguments["source"])
        dst = str(arguments["destination"])
        proto = str(arguments.get("protocol") or "tcp")
        ports = arguments.get("ports")

        parsed = load_terraform_plans(plan_paths)
        after_nacls, _ = analyze_all_nacls(parsed.after)
        result = check_path_reachability(
            parsed.after, after_nacls, src=src, dst=dst, protocol=proto, ports=ports
        )
        payload = {
            "status": result.status.value,
            "reachable": result.reachable,
            "source": src,
            "destination": dst,
            "protocol": proto,
            "ports": str(ports or "all"),
            "allowed_space": result.allowed_space.format_summary(),
            "reason": result.reason,
        }
        return {
            "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
            "isError": False,
        }

    raise ValueError(f"Unknown MCP tool: {name}")


def handle_jsonrpc_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Process a single MCP JSON-RPC 2.0 request and return a response dict (or None for notifications)."""
    method = msg.get("method")
    req_id = msg.get("id")
    params = msg.get("params") or {}

    # Notifications have no id and expect no reply
    if req_id is None:
        return None

    try:
        if method == "initialize":
            result: dict[str, Any] = {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "planreach", "version": __version__},
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": TOOLS_SCHEMA}
        elif method == "tools/call":
            tool_name = str(params.get("name") or "")
            tool_args = params.get("arguments") or {}
            result = _handle_tool_call(tool_name, tool_args)
        else:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        return {"jsonrpc": "2.0", "id": req_id, "result": result}
    except Exception as exc:  # noqa: BLE001
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": f"Error: {exc}"}],
                "isError": True,
            },
        }


def run_stdio_server(stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
    """Run newline-delimited JSON-RPC 2.0 MCP server loop over stdio."""
    for raw_line in stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            stdout.write(json.dumps(err) + "\n")
            stdout.flush()
            continue

        if not isinstance(msg, dict):
            continue
        response = handle_jsonrpc_message(msg)
        if response is not None:
            stdout.write(json.dumps(response) + "\n")
            stdout.flush()
