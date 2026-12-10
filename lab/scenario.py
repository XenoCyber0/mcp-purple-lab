"""Scenario parsing: the YAML contract run.py executes.

Split out of run.py to keep both files inside the repo's ~200-line contract.
This module owns ONE concern: turning a scenario mapping into validated
servers and steps, with every setup problem raised BEFORE anything spawns.

Two server forms:

    server: <spec>                 one server, label "server"
    servers: {label: <spec>}       a multi-server session, in mapping order

A spec is a command string (a bare .py path runs under this interpreter) or an
MCP-style argv list. Each agent_script step names its `server:` label; steps
without one go to the first server.
"""
from __future__ import annotations

import os


def server_specs(scenario: dict, scenario_path: str) -> list[tuple[str, str, str]]:
    """Return [(label, argv-or-string, script path)] for the scenario's servers."""
    if "servers" in scenario:
        if "server" in scenario:
            raise ValueError(f"use 'server' or 'servers', not both: {scenario_path}")
        table = scenario["servers"]
        if not isinstance(table, dict) or not table:
            raise ValueError(f"'servers' must be a non-empty mapping: {scenario_path}")
        items = list(table.items())
    elif "server" in scenario:
        items = [("server", scenario["server"])]
    else:
        raise ValueError(f"scenario has no 'server': {scenario_path}")
    specs = []
    for label, spec in items:
        if not isinstance(label, str) or not label:
            raise ValueError(f"server label must be a string: {scenario_path}")
        if isinstance(spec, (list, tuple)):
            if not all(isinstance(p, str) for p in spec) or not spec:
                raise ValueError(f"server must be a non-empty argv list: {scenario_path}")
            specs.append((label, [str(p) for p in spec], str(spec[-1])))
        elif isinstance(spec, str) and spec.strip():
            specs.append((label, command(spec), spec))
        else:
            raise ValueError(f"server must be a command string: {scenario_path}")
    return specs


def command(spec: str) -> str:
    # A bare script path means "this interpreter". -I isolates the server from
    # PYTHONPATH/site-packages and is safe because every lab server is stdlib-only;
    # it also removes the failure mode where a harness's PYTHONPATH breaks us.
    return ["python", "-I", spec]
