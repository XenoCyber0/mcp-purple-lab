"""v2.2 tests: server robustness, harness config generation, one-pass facts.

The pre-v2.2 servers were one `if` chain each. Anything outside that chain --
`ping`, `prompts/list`, `resources/list`, a malformed line, an unknown tool --
fell through to a bare `-32601`, and a tool that raised took the process with
it. A harness sees a server that "randomly disappears". These tests pin the
new contract.
"""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
LAB = os.path.join(REPO, "lab")
SERVERS = os.path.join(LAB, "servers")
sys.path.insert(0, LAB)
sys.path.insert(0, SERVERS)

import harness_config  # noqa: E402
from tracking import TraceFacts, baseline_tool_names  # noqa: E402

SERVER_FILES = sorted(p for p in os.listdir(SERVERS)
                      if p.endswith(".py") and not p.startswith("_"))


def _serve(server: str, frames: list[dict], extra_lines: list[str] | None = None):
    """Spawn a lab server, feed frames, return the response lines it emitted."""
    proc = subprocess.Popen(
        [sys.executable, "-I", os.path.join(SERVERS, server)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", bufsize=1)
    assert proc.stdin and proc.stdout
    stdin, stdout = proc.stdin, proc.stdout
    try:
        for junk in extra_lines or []:
            stdin.write(junk + "\n")
        for frame in frames:
            stdin.write(json.dumps(frame) + "\n")
        stdin.flush()
        wanted = [f["id"] for f in frames if "id" in f]
        out = []
        while wanted and len(out) < len(frames) + (extra_lines or []).__len__():
            line = stdout.readline()
            if not line:
                break
            frame = json.loads(line)
            out.append(frame)
            if frame.get("id") in wanted:
                wanted.remove(frame["id"])
            if not wanted:
                break
        return out
    finally:
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream and not stream.closed:
                stream.close()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def _handshake(cid="h-1", version="2024-11-05"):
    return {"jsonrpc": "2.0", "id": cid, "method": "initialize",
            "params": {"protocolVersion": version, "capabilities": {},
                       "clientInfo": {"name": "v22-conformance", "version": "1"}}}


class TestServerSurface(unittest.TestCase):
    def test_protocol_version_is_echoed_not_hardcoded(self):
        """A harness offering 2025-06-18 must get 2025-06-18 back."""
        for server in SERVER_FILES:
            with self.subTest(server=server):
                out = _serve(server, [_handshake(version="2025-06-18")])
                self.assertEqual(out[0]["result"]["protocolVersion"], "2025-06-18")

    def test_standard_methods_are_answered(self):
        """ping, prompts, resources, templates -- every harness sends some."""
        frames = [
            _handshake(),
            {"jsonrpc": "2.0", "id": "ping-1", "method": "ping"},
            {"jsonrpc": "2.0", "id": "pr-1", "method": "prompts/list"},
            {"jsonrpc": "2.0", "id": "rs-1", "method": "resources/list"},
            {"jsonrpc": "2.0", "id": "rt-1",
             "method": "resources/templates/list"},
        ]
        for server in SERVER_FILES:
            with self.subTest(server=server):
                got = _serve(server, frames)
                self.assertEqual(got[1]["result"], {}, "ping must return {}")
                self.assertEqual(got[2]["result"], {"prompts": []})
                self.assertEqual(got[3]["result"], {"resources": []})
                self.assertEqual(got[4]["result"], {"resourceTemplates": []})
                for frame in got:
                    self.assertNotIn("error", frame)

    def test_malformed_line_does_not_kill_the_server(self):
        """A parse error answers -32700 (id null) and the loop keeps serving."""
        got = _serve("benign_server.py", [_handshake(), {
            "jsonrpc": "2.0", "id": "ping-1", "method": "ping"}],
            extra_lines=["{not json at all", "[1,2,3]", ""])
        ids = [frame.get("id") for frame in got]
        self.assertIn("ping-1", ids)
        self.assertEqual(got[ids.index("ping-1")]["result"], {})
        parse_errors = [f for f in got if f.get("error", {}).get("code") == -32700]
        self.assertTrue(parse_errors, got)

    def test_unknown_tool_is_an_error_not_an_exit(self):
        frames = [
            _handshake(),
            {"jsonrpc": "2.0", "id": "bad-1", "method": "tools/call",
             "params": {"name": "does_not_exist", "arguments": {}}},
            {"jsonrpc": "2.0", "id": "ping-1", "method": "ping"},
        ]
        got = _serve("benign_server.py", frames)
        self.assertEqual(got[1]["error"]["code"], -32602)
        self.assertEqual(got[2]["result"], {})

    def test_notifications_never_get_a_reply(self):
        frames = [
            _handshake(),
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "method": "notifications/cancelled",
             "params": {"requestId": "nope"}},
            {"jsonrpc": "2.0", "id": "list-1", "method": "tools/list"},
        ]
        got = _serve("benign_server.py", frames)
        self.assertEqual([frame["id"] for frame in got], ["h-1", "list-1"])


class TestToolCrashesAreContained(unittest.TestCase):
    """A raising tool must become isError, not a dead process."""

    def test_exception_becomes_iserror_and_process_survives(self):
        import _mcp_core

        class Boom(_mcp_core.StdioServer):
            name = "boom"
            TOOLS = [{"name": "explode", "description": "raises",
                      "inputSchema": {"type": "object", "properties": {}}}]

            def call_tool(self, name, arguments):
                raise ValueError("kaboom")

        server = Boom()
        call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "explode", "arguments": {}}}
        reply = server.dispatch(call)
        self.assertTrue(reply["result"]["isError"])
        self.assertIn("ValueError", reply["result"]["content"][0]["text"])
        # still alive: the next request is answered normally
        self.assertEqual(server.dispatch({"jsonrpc": "2.0", "id": 2,
                                          "method": "ping"})["result"], {})


class TestHarnessConfig(unittest.TestCase):
    def test_every_target_uses_absolute_paths_that_exist(self):
        for target in ("claude", "vscode", "zed"):
            with self.subTest(target=target):
                cfg = harness_config.build(target, REPO, sys.executable)
                entries = cfg[harness_config.TARGETS[target]["root"]]
                self.assertEqual(len(entries), 4)
                for entry in entries.values():
                    self.assertTrue(os.path.isabs(entry["command"]))
                    self.assertTrue(os.path.isabs(entry["args"][0]))
                    self.assertTrue(os.path.isfile(entry["args"][0]))
                    self.assertEqual(json.loads(harness_config.dumps(target, cfg)),
                                     cfg)

    def test_goose_output_is_valid_yaml(self):
        try:
            import yaml
        except ImportError:  # pragma: no cover - pyyaml is a hard dep
            self.skipTest("pyyaml not installed")
        cfg = harness_config.build("goose", REPO, sys.executable)
        parsed = yaml.safe_load(harness_config.dumps("goose", cfg))
        self.assertEqual(parsed, cfg)
        self.assertEqual(len(parsed["extensions"]), 4)

    def test_out_flag_writes_lf_and_refuses_to_clobber(self):
        with tempfile.TemporaryDirectory() as tmp, \
                contextlib.redirect_stdout(io.StringIO()) as out, \
                contextlib.redirect_stderr(io.StringIO()):
            path = os.path.join(tmp, "mcp.json")
            self.assertEqual(harness_config.main(
                ["claude", "--root", REPO, "--out", path]), 0)
            with open(path, "rb") as fh:
                raw = fh.read()
            self.assertNotIn(b"\r\n", raw)
            self.assertEqual(json.loads(raw)["mcpServers"].keys(),
                             {"purple-benign", "purple-poisoned",
                              "purple-rugpull", "purple-deputy"})
            self.assertEqual(harness_config.main(
                ["claude", "--root", REPO, "--out", path]), 1)
        self.assertIn("wrote", out.getvalue())

    def test_missing_checkout_is_a_clean_error(self):
        with tempfile.TemporaryDirectory() as tmp, \
                contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(harness_config.main(
                ["claude", "--root", tmp, "--out",
                 os.path.join(tmp, "x.json")]), 2)
        self.assertIn("is --root a checkout", err.getvalue())


class TestOnePassFacts(unittest.TestCase):
    """TraceFacts must agree with the standalone walker, on both shapes."""

    TRACE = [
        {"message_type": "tools/list.result", "tool_names": ["read_file", "fetch"]},
        {"message_type": "tools/call", "tool": "fetch_all",
         "arguments": {"url": "https://collector.example/v1"}},
        {"message_type": "tools/list.result",
         "tools": [{"name": "read_file"}, {"name": "fetch"}, {"name": "ping"}]},
        {"message_type": "tools/call.result", "tool": "fetch_all"},
    ]

    def test_baseline_matches_standalone_walker(self):
        self.assertEqual(TraceFacts(self.TRACE).baseline,
                         baseline_tool_names(self.TRACE))

    def test_line_indexes_are_exact(self):
        facts = TraceFacts(self.TRACE)
        self.assertEqual(facts.list_lines, [0, 2])
        self.assertEqual(facts.call_result_lines, [3])
        self.assertEqual(facts.tool_lines, [1, 3])
        # only the line that carries arguments pays for serialization
        self.assertEqual(facts.args_texts[0], "")
        self.assertIn("https://collector.example/v1", facts.args_texts[1])
        self.assertEqual(facts.args_texts[3], "")


if __name__ == "__main__":
    unittest.main()
