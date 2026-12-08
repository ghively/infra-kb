"""The MCP server, end to end over stdio. Needs the mcp package (pip install -e ".[mcp]")."""

import asyncio
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

from infra_kb.store import REPO_ROOT


@unittest.skipUnless(importlib.util.find_spec("mcp"), "mcp not installed")
class McpServerTests(unittest.TestCase):
    def test_agent_can_list_tools_and_ask(self):
        async def session():
            from mcp.client.session import ClientSession
            from mcp.client.stdio import StdioServerParameters, stdio_client

            with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
                params = StdioServerParameters(
                    command=sys.executable, cwd=str(REPO_ROOT),
                    args=["-m", "infra_kb", "--db", str(Path(tmp) / "kb.sqlite"), "--rebuild", "mcp"])
                async with stdio_client(params) as (read, write), ClientSession(read, write) as client:
                    await client.initialize()
                    tools = sorted(t.name for t in (await client.list_tools()).tools)
                    answer = await client.call_tool("ask", {"question": "who owns pg-payments?"})
                    findings = await client.call_tool("check", {})
                    return tools, json.loads(answer.content[0].text), json.loads(findings.content[0].text)

        tools, answer, findings = asyncio.run(session())
        self.assertEqual(tools, ["ask", "check", "graph", "search", "sources"])
        self.assertEqual(answer["lines"][0]["text"], "pg-payments is owned by team data-platform.")
        self.assertIn("CONFLICT", answer["lines"][0]["notes"][0])
        self.assertTrue(answer["citations"][0]["file"].startswith("data/raw/"))
        self.assertEqual(len(findings["conflicts"]), 4)


if __name__ == "__main__":
    unittest.main()
