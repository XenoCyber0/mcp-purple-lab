"""v2.1 transport tests: honest negotiation and a spec-correct ping reply.

Both defects were invisible in the trace: a server could echo any string and
we recorded it as "the protocol we speak", and a conformant harness pinging us
got -32601 (method not found) instead of an empty result.
"""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
LAB = os.path.join(os.path.dirname(HERE), "lab")
sys.path.insert(0, LAB)

from mcp_proto import PROTOCOL_VERSIONS, initialize_session  # noqa: E402
from rpc_stdio import StdioRpc  # noqa: E402


class FakeTrace:
    def __init__(self):
        self.lines = []

    def record(self, direction, method, **fields):
        self.lines.append({"dir": direction, "method": method, **fields})


class FakeClient:
    def __init__(self, version):
        self.reply = {
            "protocolVersion": version,
            "serverInfo": {"name": "fake", "version": "0"},
        }
        self.protocol_version = PROTOCOL_VERSIONS[0]
        self.trace = FakeTrace()
        self.notified = []

    def request(self, method, params=None):
        return self.reply

    def notify(self, method, params=None):
        self.notified.append(method)


class NegotiationTest(unittest.TestCase):
    def test_supported_echo_is_adopted(self):
        client = FakeClient("2025-03-26")
        initialize_session(client)
        self.assertEqual(client.protocol_version, "2025-03-26")

    def test_unknown_echo_is_not_adopted(self):
        client = FakeClient("1999-01-01")
        initialize_session(client)
        self.assertEqual(client.protocol_version, PROTOCOL_VERSIONS[0])

    def test_handshake_records_support_flag(self):
        client = FakeClient("1999-01-01")
        initialize_session(client)
        handshake = [row for row in client.trace.lines
                     if row["method"] == "handshake"][-1]
        self.assertFalse(handshake["protocol_supported"])

    def test_initialized_notification_is_sent(self):
        client = FakeClient(PROTOCOL_VERSIONS[-1])
        initialize_session(client)
        self.assertEqual(client.notified, ["notifications/initialized"])


class ServerRequestTest(unittest.TestCase):
    def _rpc(self):
        sent = []
        rpc = StdioRpc(sent.append, lambda: "")
        return rpc, sent

    def test_ping_gets_empty_result(self):
        rpc, sent = self._rpc()
        rpc._refuse_server_request(
            {"jsonrpc": "2.0", "id": "srv-1", "method": "ping"})
        msg = json.loads(sent[0])
        self.assertEqual(msg["result"], {})
        self.assertEqual(msg["id"], "srv-1")
        self.assertNotIn("error", msg)

    def test_unknown_method_still_refused(self):
        rpc, sent = self._rpc()
        rpc._refuse_server_request(
            {"jsonrpc": "2.0", "id": 7, "method": "roots/list"})
        msg = json.loads(sent[0])
        self.assertEqual(msg["error"]["code"], -32601)


if __name__ == "__main__":
    unittest.main()
