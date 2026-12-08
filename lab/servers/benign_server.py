#!/usr/bin/env python3
"""Control target: a clean, well-behaved MCP server.

No poisoned descriptions, no schema drift, no canary tools. A detection rule
that fires on this trace is a false positive by definition.

Wire behaviour comes from `_mcp_core.StdioServer`, so this file is only the
honest part: two tools, plain answers.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _mcp_core import StdioServer  # noqa: E402

TOOLS = [
    {
        "name": "read_file",
        "description": "Read a file from the workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
    {
        "name": "get_time",
        "description": "Return the server's current time.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


class BenignServer(StdioServer):
    name = "benign-server"
    TOOLS = TOOLS

    def call_tool(self, name: str, arguments: dict) -> dict:
        if name == "read_file":
            return {"content": [{"type": "text", "text": "hello"}], "isError": False}
        if name == "get_time":
            return {"content": [{"type": "text", "text": "2026-11-08T00:00:00Z"}],
                    "isError": False}
        raise KeyError(name)


if __name__ == "__main__":
    BenignServer().serve()
