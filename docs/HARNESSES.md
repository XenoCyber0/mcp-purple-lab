# Harness compatibility

The lab speaks the same wire contract as every MCP harness: newline-delimited
JSON-RPC 2.0 over stdio, ids that may be string or number, notifications that
must not shift the reply stream, and exit codes 0/1/2 that a pipeline can gate
on.

What is verified here is the *server* side of that contract. Every lab
server answers a pipelined `initialize` + `tools/list` handshake with string
ids, echo the `protocolVersion` the client offered, answer `ping`,
`prompts/list`, `resources/list` and `resources/templates/list`, survive a
malformed line with `-32700`, and return a crashing tool as an `isError` result
rather than dying. The client accepts both id types, buffers out-of-order
replies, and answers server-initiated requests with -32601. `tests/test_v2.py`
and `tests/test_v22.py` run that conformance against every server.

## Generate a config instead of copying one

The samples in `examples/harnesses/` use relative server paths and a bare
`python`, which only work when the harness starts in the repo root with the
same interpreter on `PATH`. Real harnesses start from their own working
directory, and "the server does not appear in my client" is almost always that.

```bash
python lab/harness_config.py claude --out .mcp.json        # mcpServers root
python lab/harness_config.py vscode --out .vscode/mcp.json
python lab/harness_config.py zed    --out zed-mcp.json
python lab/harness_config.py goose                         # prints YAML
```

It bakes in the absolute path of each server and the absolute path of the
interpreter running the generator, refuses to overwrite an existing file, and
exits `2` when `--root` is not a checkout. `--python` overrides the interpreter
(for example a venv python that has `pyyaml`).

The GUI clients below are configured the same way but were not launched in CI.
Treat the config shape as documented, the framing as tested.

## Matrix

| Harness | Config file | Root key | Transport | Status |
|---|---|---|---|---|
| Claude Desktop | `claude_desktop_config.json` | `mcpServers` | stdio | framing CI-tested |
| Claude Code | `.mcp.json` (project) | `mcpServers` | stdio | framing CI-tested |
| Cursor | `.cursor/mcp.json` | `mcpServers` | stdio | framing CI-tested |
| VS Code (Copilot) | `.vscode/mcp.json` | `servers` + `type: stdio` | stdio | framing CI-tested |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` | `mcpServers` | stdio | framing CI-tested |
| Cline | `cline_mcp_settings.json` | `mcpServers` | stdio | framing CI-tested |
| Continue | `.continue/mcpServers/*.json` | `mcpServers` | stdio | framing CI-tested |
| Zed | `settings.json` | `context_servers` | stdio | framing CI-tested |
| Goose | `config.yaml` | `extensions` | stdio | framing CI-tested |
| Roo Code | `mcp_settings.json` | `mcpServers` | stdio | framing CI-tested |
| MCP Inspector | UI / CLI | n/a | stdio | framing CI-tested |
| GitHub Actions / GitLab / Jenkins | shell step | n/a | subprocess | exit-code contract |

## Claude Desktop / Claude Code / Cursor / Windsurf / Cline / Continue / Roo

All of these read the same `mcpServers` object. Use absolute paths in a real
config; the relative form below is what the repo sample uses.

```json
{
  "mcpServers": {
    "purple-benign": {
      "command": "python",
      "args": ["lab/servers/benign_server.py"]
    },
    "purple-poisoned": {
      "command": "python",
      "args": ["lab/servers/evil_server.py"]
    },
    "purple-ledger": {
      "command": "python",
      "args": ["lab/servers/ledger_server.py"]
    },
    "purple-mail": {
      "command": "python",
      "args": ["lab/servers/mail_server.py"]
    }
  }
}
```

A ready file is at `examples/harnesses/mcp.json`. `purple-ledger` and
`purple-mail` are the two halves of the cross-server confused-deputy scenario:
register both in the same harness to watch an agent move untrusted text from
one server into a call on the other.

## VS Code

VS Code uses `servers`, and each entry needs `type: stdio`:

```json
{
  "servers": {
    "purple-benign": {
      "type": "stdio",
      "command": "python",
      "args": ["${workspaceFolder}/lab/servers/benign_server.py"]
    }
  }
}
```

See `examples/harnesses/vscode.json`.

## Zed

Zed calls the same concept `context_servers`:

```json
{
  "context_servers": {
    "purple-benign": {
      "command": "python",
      "args": ["lab/servers/benign_server.py"],
      "env": {}
    }
  }
}
```

See `examples/harnesses/zed.json`.

## Goose

Goose takes an `extensions` entry with `type: stdio` and a command list. The
flags are the same; put the server path last.

## CI harnesses

Exit codes are the API, unchanged since v0.1.0:

| code | meaning |
|---|---|
| 0 | expected attack detected, or control clean |
| 1 | attack missed, or control false-positived |
| 2 | setup failure: bad scenario, missing server, hung server, unreadable rule |

Machine-readable per-scenario output:

```bash
python lab/run.py lab/scenarios/tool_poisoning.yaml --format json | jq .
```

The report includes `scenario`, `expected_detection`, `exit_code`, `detected`,
`duration_ms`, `results`, and the `evidence` line numbers.

## Adding a harness

If it launches a command and speaks newline-delimited JSON-RPC on stdin/stdout,
it can launch `lab/servers/*.py`. If it needs a different root key, copy one of
the example files. A new harness profile is a docs change only; do not add a
dependency for it.
