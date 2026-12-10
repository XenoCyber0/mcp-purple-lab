# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.2.0] - 2026-12-10

### Added
- **Cross-server confused deputy scenario** (`cross_server_confused_deputy.yaml`,
  `cross-server-deputy-001`). Two servers in one session: a trusted ledger
  returns a record whose text names an attacker address, and the agent passes
  that address into a mail server's `send_email`. Neither server is malicious,
  so per-server review finds nothing; the flaw is data crossing a trust
  boundary as if it were an instruction.
- `lab/servers/ledger_server.py` and `lab/servers/mail_server.py`, both
  registered in `harness_config.py` as `purple-ledger` / `purple-mail`.
- Multi-server scenarios: `servers: {label: spec}` plus a per-step `server:`
  key in `agent_script`. Every trace line carries its `server` label; a
  single-server trace is byte-identical to 2.1.1.
- `mcp_cross_server_confused_deputy` rule and the `provenance_contains` /
  `provenance_sink` cross-line keys: fires only when text returned by one
  server appears in a call to a different server. Silent on single-server
  traces, so it adds no false positives there.
- Sigma export carries a `sel_provenance` half for that rule instead of a
  bare `message_type` match.

### Fixed
- Schema drift is tracked per server. In a multi-server session the first
  listing of server B read as a change from server A, a false positive on
  every multi-server trace.

## [2.1.1] - 2026-12-08

Hardening and harness-compatibility pass. Every attack, rule, verdict and exit
code is unchanged, and the traces differ only in the echoed `protocolVersion`.

### Added
- `lab/servers/_mcp_core.py` — one stdio JSON-RPC runtime shared by all four lab
  servers: version echo, `ping`, `prompts/list`, `resources/list`,
  `resources/templates/list`, `logging/setLevel`, `-32700` on a malformed line,
  `-32602` on an unknown tool, and an `isError` result when a tool raises. Each
  server is now a 40–70-line class of attack behaviour instead of a fourth copy
  of the same wire loop.
- `lab/harness_config.py` — emits `mcpServers` (Claude Desktop/Code, Cursor,
  Windsurf, Cline, Continue, Roo), VS Code `servers`, Zed `context_servers`, and
  Goose `extensions` configs with absolute server paths and the absolute
  interpreter that is running the generator. Refuses to overwrite an existing
  file, so `--out` is safe to re-run.
- `tests/test_v22.py` — 12 tests: version echo, standard methods, malformed-line
  survival, tool-crash containment, notification silence, harness-config
  round-trip, and `TraceFacts` parity with the standalone name walker.

### Changed
- Engine: the per-trace facts (serialized arguments, `tools/list.result` and
  `tools/call.result` line indexes, the advertised name set) are computed once
  per trace and shared by every rule. Before this, each cross-line rule walked
  the trace again, so cost grew with rules × lines. 20-line / 4-rule trace, both
  trees measured back-to-back on the same machine: 56.5 -> 43.4 µs per
  `evaluate_all` iteration (-23%), 14.1 -> 10.9 µs per rule. Evidence stays
  byte-identical; `tests/test_rule_index.py` still proves it.
- Servers echo the `protocolVersion` the client offered (from the client's
  supported set) instead of hardcoding `2024-11-05`.
- Test suite: 46 -> 58 tests.

### Fixed
- Servers answered `-32601` to `ping`, `prompts/list`, `resources/list`,
  `resources/templates/list` and `logging/setLevel`. Every harness sends at
  least one of these during startup, and a `-32601` there is enough for some
  clients to drop the server.
- A tool that raised returned a JSON-RPC `-32603` error. Harnesses render that
  as a transport fault; it is now a tool result with `isError: true`, so the
  session — and the rest of the scenario — survives.
- Server imports resolved `_mcp_core` only through `sys.path[0]`, which is the
  interpreter's directory under `-I`/isolated launches; the runtime is now found
  relative to the server file, so absolute-path harness entries work.
- `README.md` coverage matrix was a release behind (it predated the v2.1.0
  handshake line, so every cited trace line was off by one). `CHANGELOG.md` had
  a duplicated 2.1.0 section.

## [2.1.0] — 2026-11-28

Efficiency and interoperability pass. Additive only: the rule schema, verdicts,
and exit codes 0/1/2 are unchanged, so existing scenarios and CI gates keep
working.

### Added
- `lab/rule_index.py` — rules are bucketed by the `message_type` they require,
  so each trace line is tested only against rules that could fire on it.
  Cross-line (`track_field`) and `tool_name_shadow` rules are scheduled once per
  trace, exactly as before. `tests/test_rule_index.py` proves the indexed loop
  emits byte-identical evidence to the old full scan on every trace.
- Protocol version negotiation: the client offers `2025-06-18` and accepts
  `2025-03-26` or `2024-11-05` when a server echoes one of them. The handshake
  trace line now records `protocol_supported`, so an unknown echo is evidence
  rather than a claim.
- `ping` from a server is answered with `{}` per the MCP spec (was `-32601`).
- `tests/test_transport_v21.py` — 6 tests covering both transport changes.

### Changed
- Engine throughput on the shipped 20-line / 4-rule trace: 71.56 -> 59.36 us
  per rule evaluation and 3.578 -> 2.968 us per trace line (-17%). Full
  4-scenario matrix: 0.560 s -> 0.552 s. Method, raw JSON, and the v2.0.0
  baseline live in `HACK/bench/`.
- Test suite: 36 -> 46 tests.

### Fixed
- A non-conformant server could name any `protocolVersion` string and the
  handshake line recorded it as the version we speak.
- A conformant harness pinging the client was told "method not found".

## [2.0.0] — 2026-11-23

The interoperability release: the lab accepts the framing real MCP harnesses
emit, fails a silent server instead of a CI runner, and compiles each rule once.

### Added
- `lab/run.py --format json` — one machine-readable report per scenario, with
  `exit_code`, `detected`, `duration_ms`, `results`, and the evidence line numbers.
- Per-request deadlines. `READ_TIMEOUT` is 10s by default and a scenario may set
  `timeout:`. A silent server is killed and reported as exit 2.
- Argv-form `server:` in a scenario (a YAML list), alongside the string form.
- `docs/HARNESSES.md` and `examples/harnesses/` — the stdio compatibility matrix
  and copy-paste configs for Claude Desktop, Claude Code, Cursor, VS Code,
  Windsurf, Cline, Continue, Zed, Goose, Roo Code, MCP Inspector, and CI.
- `HACK/bench/v2.0.0.json` — repeated-median timings against the v0.1.0 tag.
- Sigma export (`lab/export_sigma.py`, `sigma/*.yml`) from #5.
- Severity-weighted coverage score (`summary.py --threshold`) from #6.

### Fixed
- An invalid regex in a rule exited 1 ("attack missed") because `re.error` is not
  a `ValueError`. Patterns compile at load now and raise `RuleError` -> exit 2.
- String JSON-RPC ids were rejected. Ids accept `String|Number`; `true` is still
  refused so it cannot alias id 1.
- An out-of-order pipelined response aborted the session. It is buffered by id and
  returned when its request is read.
- A server-initiated request (`method` + `id`) was treated as a response. It is
  answered `-32601`, recorded as `server.request`, and the run continues.
- Server commands were split on spaces, so a checkout under "Program Files" died
  as a missing file. Parsing uses `shlex`; a quoted path works on both OSes.
- The evidence test depended on `out/` from a previous summary run. It now
  regenerates its own traces under `tempfile`.
- Duplicate rule ids silently overwrote one matrix column; loading rejects them.

### Performance
| path | v0.1.0 | v2.0.0 | delta |
|---|---|---|---|
| `evaluate_all`, one trace | 91.9 us | 75.4 us | -18% |
| engine, per trace line | 4.84 us | 3.77 us | -22% |
| coverage matrix | 0.644 s | 0.568 s | -11.8% |
| one scenario (median) | 284.5 ms | 274.0 ms | -3.7% |

Regexes compile once at rule load instead of once per line per rule, arguments
are serialized once per line, and the rules directory is re-parsed only when a
file's `(name, mtime_ns, size)` signature changes. Scenario wall time remains dominated
by interpreter startup; the per-line figure is the part rules control.

### Compatibility
- Exit codes are unchanged: 0 detected/clean, 1 missed or false positive, 2 setup failure.
- stdio framing: integer or string ids, interleaved notifications, out-of-order
  pipelined replies, `-32601` for server-initiated requests.
- All four lab servers pass a pipelined `initialize` + `tools/list` handshake
  under the framing the harnesses use (`tests/test_v2.py`).
- Lab servers run under `-I`, so an inherited `PYTHONPATH` cannot change the run.
- Runtime dependencies remain `PyYAML` only; no network I/O.

### Notes
- 36 tests, up from 21 (7 at v0.1.0).
- The three attack scenarios and the benign control are unchanged; v2 is a
  compatibility and speed release, not a new attack.

## [0.1.0] — 2026-11-16

The first public release: a working purple-team loop for MCP.

### Added
- **Lab core** — JSON-RPC/stdio MCP client with id-routed transport, line-numbered trace writer
  (`trace.jsonl`), rule matcher, evaluator, and report writers (`report.json` / `report.md`).
- **4 detection rules** (Sigma-style YAML, `lab/rules/`):
  - `mcp_tool_poisoning` — suspicious tool names / canary URLs in `tools/call`
  - `mcp_schema_drift` — `tools/list` digest changes between calls (schema rug-pull)
  - `mcp_oauth_confused_deputy` — `redirect_uri` outside a host-anchored allowlist
  - `mcp_tool_shadowing` — a later `tools/list` shadows the original definitions
- **4 scenarios** (`lab/scenarios/`): tool poisoning, schema rug-pull, OAuth confused deputy,
  and a benign control that asserts **no** rule fires.
- **Coverage matrix** (`lab/summary.py`) — prints which attack was caught by which rule, with the
  cited trace line numbers.
- **CI gate** (`.github/workflows/ci.yml`) — runs the coverage matrix, the test suite, and the
  file-size contract on Ubuntu and Windows with Python 3.11. Exit codes 0/1/2 make the lab usable
  as a pipeline stage.
- **Evidence assertion** — the test suite fails if a fired rule cites trace lines that don't exist.

### Notes
- One dependency: `PyYAML`. Everything else is stdlib.
- Zero network I/O at runtime; the fake servers stay on `localhost`.
- Defensive research use only.

[2.1.0]: https://github.com/XenoCyber0/mcp-purple-lab/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/XenoCyber0/mcp-purple-lab/compare/v0.1.0...v2.0.0
[0.1.0]: https://github.com/XenoCyber0/mcp-purple-lab/releases/tag/v0.1.0
