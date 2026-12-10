#!/usr/bin/env python3
"""Emit a harness config that points at THIS checkout, with absolute paths.

    python lab/harness_config.py claude --out .mcp.json
    python lab/harness_config.py vscode --out .vscode/mcp.json
    python lab/harness_config.py zed    --out zed-mcp.json
    python lab/harness_config.py goose            # prints YAML
    python lab/harness_config.py claude           # prints to stdout

Why this exists: the samples in `examples/harnesses/` use relative paths and a
bare `python`, which work only when the harness happens to start in the repo
root with the same interpreter on PATH. Real harnesses start from their own
working directory and their own PATH -- that is the single most common reason a
lab server "does not appear" in a client. This generator bakes in the absolute
server paths and the absolute interpreter that is running it.

Entry naming is fixed (not derived from filenames) so a config diff is readable:

    purple-benign purple-poisoned purple-rugpull purple-deputy
"""
from __future__ import annotations

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

SERVERS = (
    ("purple-benign", "benign_server.py"),
    ("purple-poisoned", "evil_server.py"),
    ("purple-rugpull", "rugpull_server.py"),
    ("purple-deputy", "confused_deputy_server.py"),
    ("purple-ledger", "ledger_server.py"),
    ("purple-mail", "mail_server.py"),
)

# root key -> per-entry extras, per harness family
TARGETS = {
    "claude": {"root": "mcpServers", "stdio_type": False, "env": False},
    "vscode": {"root": "servers", "stdio_type": True, "env": False},
    "zed": {"root": "context_servers", "stdio_type": False, "env": True},
    "goose": {"root": "extensions", "stdio_type": False, "env": False},
}


def server_paths(root: str) -> list[tuple[str, str]]:
    """(entry name, absolute server path), in a stable order."""
    return [(name, os.path.join(root, "lab", "servers", filename))
            for name, filename in SERVERS]


def build(target: str, root: str, python: str) -> dict:
    """The config object a harness would read, as plain Python data."""
    if target not in TARGETS:
        raise ValueError(f"unknown target {target!r}; pick one of {sorted(TARGETS)}")
    spec = TARGETS[target]
    entries: dict[str, dict] = {}
    for name, path in server_paths(root):
        if not os.path.isfile(path):
            raise FileNotFoundError(f"{path} is missing -- is --root a checkout?")
        entry: dict = {}
        if target == "goose":
            entry = {"name": name, "type": "stdio", "cmd": python,
                     "args": [path], "enabled": True}
        else:
            if spec["stdio_type"]:
                entry["type"] = "stdio"
            entry["command"] = python
            entry["args"] = [path]
            if spec["env"]:
                entry["env"] = {}
        entries[name] = entry
    return {spec["root"]: entries}


def dumps(target: str, config: dict) -> str:
    """Serialize in the format the target actually consumes (LF endings)."""
    if target != "goose":
        return json.dumps(config, indent=2) + "\n"
    lines = ["extensions:"]
    for name, entry in config["extensions"].items():
        lines.append(f"  {name}:")
        for key in ("name", "type", "cmd"):
            value = entry[key]
            # json.dumps gives a double-quoted scalar, which is valid YAML and
            # survives Windows backslashes; plain scalars would not.
            rendered = value if key == "name" else json.dumps(value)
            lines.append(f"    {key}: {rendered}")
        lines.append("    args:")
        for arg in entry["args"]:
            lines.append(f"      - {json.dumps(arg)}")
        lines.append("    enabled: true")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Emit a harness config with absolute paths for this checkout.")
    ap.add_argument("target", choices=[*sorted(TARGETS), "all"])
    ap.add_argument("--root", default=os.path.dirname(HERE),
                    help="repository root (default: parent of this file)")
    ap.add_argument("--python", default=sys.executable,
                    help="interpreter command the harness should spawn")
    ap.add_argument("--out", default=None,
                    help="write here instead of stdout (refuses to overwrite)")
    args = ap.parse_args(argv)

    root = os.path.abspath(args.root)
    try:
        if args.target == "all":
            text = json.dumps(
                {t: build(t, root, args.python) for t in ("claude", "vscode", "zed")},
                indent=2) + "\n"
        else:
            text = dumps(args.target, build(args.target, root, args.python))
    except (ValueError, FileNotFoundError) as exc:
        print(f"harness_config: {exc}", file=sys.stderr)
        return 2

    if args.out is None:
        sys.stdout.write(text)
        return 0
    if os.path.exists(args.out):
        print(f"harness_config: {args.out} exists -- refusing to overwrite",
              file=sys.stderr)
        return 1
    os.makedirs(os.path.dirname(os.path.abspath(args.out)) or ".", exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
