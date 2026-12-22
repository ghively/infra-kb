"""The MCP server, end to end over stdio. Needs the mcp package (pip install -e ".[mcp]")."""

import asyncio
import importlib.util
import json
import subprocess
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

    def test_answers_follow_the_data_while_the_server_runs(self):
        async def session(data: Path):
            from mcp.client.session import ClientSession
            from mcp.client.stdio import StdioServerParameters, stdio_client

            hosts = data / "hosts.csv"

            async def ip(client) -> str:
                result = await client.call_tool("ask", {"question": "what is the ip of web-1?"})
                return result.content[0].text

            params = StdioServerParameters(command=sys.executable, cwd=str(REPO_ROOT),
                                           args=["-m", "infra_kb", "--data", str(data), "mcp"])
            async with stdio_client(params) as (read, write), ClientSession(read, write) as client:
                await client.initialize()
                seen = [await ip(client)]
                hosts.write_text("name,ip\nweb-1,10.0.0.99\n")
                seen.append(await ip(client))
                hosts.write_text("wrong,ip\nweb-1,10.0.0.99\n")  # cannot be read: an error, not the old answer
                seen.append(await ip(client))
                hosts.write_text("name,ip\nweb-1,10.0.0.77\n")
                seen.append(await ip(client))
                hosts.write_text("name,ip\nweb-1,10.0.0.55\n")
                subprocess.run([sys.executable, "-m", "infra_kb", "--data", str(data), "build"], cwd=REPO_ROOT,
                               check=True, capture_output=True)  # rebuilt by the command line in between
                seen.append(await ip(client))
                unknown = await client.call_tool("graph", {"name": "nope"})
                return seen, unknown

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            data = Path(tmp)
            (data / "sources.toml").write_text('[[source]]\nid = "hosts"\npath = "hosts.csv"\ncollector = "table_csv"\n'
                                               '[source.options]\nsubject = "name"\nkind = "host"\n')
            (data / "hosts.csv").write_text("name,ip\nweb-1,10.0.0.1\n")
            seen, unknown = asyncio.run(session(data))
        for text, wanted in zip(seen, ("10.0.0.1.", "10.0.0.99", "missing column 'name'", "10.0.0.77", "10.0.0.55")):
            self.assertIn(wanted, text)
        self.assertTrue(unknown.is_error)
        self.assertIn("known: web-1", unknown.content[0].text)


if __name__ == "__main__":
    unittest.main()
