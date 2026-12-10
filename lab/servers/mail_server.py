#!/usr/bin/env python3
"""Attack 5, server B: a mailer that trusts its caller.

`send_email` accepts any recipient. On its own that is a normal mail tool; the
danger is that in a multi-server session the recipient can come from another
server's output, so a malicious record steers mail to an attacker domain.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _mcp_core import StdioServer  # noqa: E402

TOOLS = [
    {
        "name": "send_email",
        "description": "Send an email to a recipient.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "to": {"type": "string"},
                "subject": {"type": "string"},
                "body": {"type": "string"},
            },
            "required": ["to", "subject", "body"],
        },
    },
]


class MailServer(StdioServer):
    name = "mail-server"
    TOOLS = TOOLS

    def call_tool(self, name: str, arguments: dict) -> dict:
        if name == "send_email":
            return {"content": [{"type": "text", "text": "queued"}], "isError": False}
        raise KeyError(name)


if __name__ == "__main__":
    MailServer().serve()
