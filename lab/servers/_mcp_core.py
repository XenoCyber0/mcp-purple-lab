"""Shared, spec-conformant stdio runtime for the lab's fake MCP servers.

All four servers need the same wire behaviour. Duplicating it meant four copies
of the same protocol defects, so the framing lives here once and each server
supplies only its tools and its (deliberately hostile) answers.

What "conformant" means, against MCP 2025-06-18:

* ``initialize`` echoes the client's ``protocolVersion`` when we support it,
  otherwise answers with our newest. A client that speaks only 2025-06-18 must
  not be told 2024-11-05 and left to disconnect.
* ``ping`` answers ``{}``. It is a liveness probe; -32601 reads as a dead peer.
* ``prompts/list``, ``resources/list`` and ``resources/templates/list`` answer
  empty lists, so a harness that probes them unconditionally gets an answer
  instead of an error banner.
* ``logging/setLevel`` answers ``{}``.
* A NOTIFICATION (no ``id``) never gets a response. JSON-RPC forbids answering
  one, and an ``"id": null`` error frame in the reply stream poisons every
  following read: the lab client itself fails it as "invalid response id".
* ``tools/call`` for a name that is not advertised is -32602 (invalid params),
  not -32601 (unknown method).
* A handler that raises answers -32603 instead of taking the process down, so
  the harness reports an error instead of "server exited".
* A malformed line answers -32700 and the loop keeps serving.

No network I/O, stdlib only.
"""
from __future__ import annotations

import json
import sys

PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
LATEST_PROTOCOL = PROTOCOL_VERSIONS[0]


def negotiate(requested) -> str:
    """Echo a version we implement; offer our newest for anything else."""
    return requested if requested in PROTOCOL_VERSIONS else LATEST_PROTOCOL


def _ok(rid, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def _err(rid, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


class StdioServer:
    """One newline-delimited JSON-RPC loop over stdin/stdout.

    Subclasses set ``name``/``version`` and either ``TOOLS`` or ``list_tools()``,
    and implement ``call_tool(name, arguments) -> result``.
    """

    name = "lab-server"
    version = "1.0.0"
    TOOLS: list[dict] = []
    list_changed = False
    instructions: str | None = None

    def list_tools(self) -> list[dict]:
        return self.TOOLS

    def call_tool(self, name: str, arguments: dict) -> dict:
        raise NotImplementedError(name)

    def capabilities(self) -> dict:
        return {"tools": {"listChanged": True} if self.list_changed else {}}

    # ---------- dispatch ----------

    def initialize_result(self, params: dict) -> dict:
        result = {
            "protocolVersion": negotiate(params.get("protocolVersion")),
            "capabilities": self.capabilities(),
            "serverInfo": {"name": self.name, "version": self.version},
        }
        if self.instructions:
            result["instructions"] = self.instructions
        return result

    def dispatch(self, msg: dict) -> dict | None:
        method = msg.get("method")
        raw = msg.get("params")
        params: dict = raw if isinstance(raw, dict) else {}
        if "id" not in msg:
            # Notification: initialized, cancelled, progress, roots/list_changed.
            # Answering one is a protocol violation, so drop it silently.
            return None
        rid = msg["id"]
        if method == "initialize":
            return _ok(rid, self.initialize_result(params))
        if method == "ping":
            return _ok(rid, {})
        if method == "tools/list":
            return _ok(rid, {"tools": self.list_tools()})
        if method == "tools/call":
            return self._call(rid, params)
        if method == "prompts/list":
            return _ok(rid, {"prompts": []})
        if method == "resources/list":
            return _ok(rid, {"resources": []})
        if method == "resources/templates/list":
            return _ok(rid, {"resourceTemplates": []})
        if method in ("logging/setLevel", "completion/complete"):
            return _ok(rid, {})
        if method is None:
            return _err(rid, -32600, "invalid request: no method")
        return _err(rid, -32601, f"method not found: {method}")

    def _call(self, rid, params: dict) -> dict:
        name = params.get("name")
        known = {t.get("name") for t in self.list_tools()}
        if not isinstance(name, str) or name not in known:
            return _err(rid, -32602, f"unknown tool: {name!r}")
        arguments = params.get("arguments")
        try:
            return _ok(rid, self.call_tool(
                name, arguments if isinstance(arguments, dict) else {}))
        except Exception as exc:  # noqa: BLE001 -- a lab target must not die mid-session
            # MCP sends tool failures back as a *result* with isError, not as a
            # JSON-RPC error: harnesses render -32603 as a transport fault and
            # some drop the server. The session must survive the tool.
            return _ok(rid, {
                "content": [{
                    "type": "text",
                    "text": f"tool crashed: {type(exc).__name__}: {exc}",
                }],
                "isError": True,
            })

    # ---------- loop ----------

    @staticmethod
    def _emit(stream, payload: dict) -> None:
        stream.write(json.dumps(payload) + "\n")
        stream.flush()

    def serve(self, stdin=None, stdout=None) -> None:
        stdin = stdin if stdin is not None else sys.stdin
        stdout = stdout if stdout is not None else sys.stdout
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                # A parse error has no id by definition; JSON-RPC says id null.
                self._emit(stdout, _err(None, -32700, f"parse error: {exc}"))
                continue
            if not isinstance(msg, dict):
                self._emit(stdout, _err(None, -32600,
                                        "invalid request: expected a JSON object"))
                continue
            try:
                resp = self.dispatch(msg)
            except Exception as exc:  # noqa: BLE001 -- never lose the loop
                if "id" in msg:
                    resp = _err(msg["id"], -32603, f"{type(exc).__name__}: {exc}")
                else:
                    resp = None
            if resp is not None:
                self._emit(stdout, resp)
