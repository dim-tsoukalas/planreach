"""Tests for CLI commands and zero-dependency JSON-RPC 2.0 stdio MCP server."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path

from planreach.cli import main as cli_main
from planreach.formatters.markdown import PR_COMMENT_MARKER
from planreach.mcp_server import handle_jsonrpc_message, run_stdio_server

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples" / "ai-agent-alb-outage"


class TestCLIAndMCP(unittest.TestCase):
    def test_cli_diff_markdown_and_exit_code(self) -> None:
        plan_path = str(EXAMPLES_DIR / "plan.json")
        inv_path = str(EXAMPLES_DIR / "planreach.yaml")
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / "planreach_test_report.md"
            rc = cli_main(
                [
                    "diff",
                    plan_path,
                    "--invariants",
                    inv_path,
                    "--format",
                    "markdown",
                    "--output",
                    str(out_file),
                ]
            )
            self.assertEqual(rc, 1)  # Blocking invariant failures
            content = out_file.read_text(encoding="utf-8")
            self.assertIn(PR_COMMENT_MARKER, content)
            self.assertIn("NACL_SHADOWED_CONTRADICTION", content)
            self.assertIn("NACL_STATELESS_RETURN_TRAP", content)

    def test_cli_check_command(self) -> None:
        plan_path = str(EXAMPLES_DIR / "plan.json")
        # DB is NOT reachable from internet -> exit code 2
        rc_blocked = cli_main(
            ["check", plan_path, "--from", "internet", "--to", "sg:prod-db", "--ports", "5432"]
        )
        self.assertEqual(rc_blocked, 2)

        # App -> DB on 5432 IS reachable -> exit code 0
        rc_ok = cli_main(
            ["check", plan_path, "--from", "sg:prod-app", "--to", "sg:prod-db", "--ports", "5432"]
        )
        self.assertEqual(rc_ok, 0)

        # Missing SG returns UNKNOWN -> exit code 3 (fail-closed)
        rc_unknown = cli_main(
            ["check", plan_path, "--from", "internet", "--to", "sg:does-not-exist", "--ports", "5432"]
        )
        self.assertEqual(rc_unknown, 3)

    def test_mcp_initialize_list_and_tool_calls(self) -> None:
        plan_path = str(EXAMPLES_DIR / "plan.json")
        inv_path = str(EXAMPLES_DIR / "planreach.yaml")

        init_resp = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert init_resp is not None
        self.assertEqual(init_resp["result"]["serverInfo"]["name"], "planreach")

        list_resp = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert list_resp is not None
        tool_names = {t["name"] for t in list_resp["result"]["tools"]}
        self.assertEqual(tool_names, {"verify_terraform_plan", "check_reachability"})

        verify_resp = handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "verify_terraform_plan",
                    "arguments": {"plan_paths": [plan_path], "invariants_path": inv_path},
                },
            }
        )
        assert verify_resp is not None
        self.assertFalse(verify_resp["result"]["isError"])
        payload = json.loads(verify_resp["result"]["content"][0]["text"])
        self.assertTrue(payload["has_blocking_failures"])

        # Stdio loop round-trip test
        req_stream = io.StringIO(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": "check_reachability",
                        "arguments": {
                            "plan_paths": [plan_path],
                            "source": "internet",
                            "destination": "sg:prod-db",
                            "protocol": "tcp",
                            "ports": "5432",
                        },
                    },
                }
            )
            + "\n"
        )
        resp_stream = io.StringIO()
        run_stdio_server(stdin=req_stream, stdout=resp_stream)
        line = resp_stream.getvalue().strip()
        parsed = json.loads(line)
        reach_data = json.loads(parsed["result"]["content"][0]["text"])
        self.assertFalse(reach_data["reachable"])


if __name__ == "__main__":
    unittest.main()
