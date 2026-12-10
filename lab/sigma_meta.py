"""Single-key Sigma mapping and metadata for export_sigma.py.

Split out of export_sigma.py to keep both files inside the repo's ~200-line
contract. This module owns how ONE lab match key becomes Sigma selection
lines, plus the small lookups (author, severity level, URL argument) the
exporter's document builder needs. build_detection() stays in export_sigma.py
because it is the one place that knows how the keys combine.
"""
from __future__ import annotations

import os
import subprocess

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FALLBACK_AUTHOR = "mcp-purple-lab"
URL_ARGS = ("redirect_uri", "url", "destination", "endpoint", "webhook")
SIGMA_LEVELS = {"informational", "low", "medium", "high", "critical"}
MATCH_MAP = {
    "message_type": "message_type",
    "tool": "tool",
    "tool_name_contains": "tool|contains",
    "tool_name_regex": "tool|re",
    "arguments_contains": "arguments|contains",
    "arguments_contains_url": "arguments|re",
    "arguments_keys": "arguments|contains|all",
}


def author() -> str:
    try:
        out = subprocess.run(["git", "config", "user.name"], cwd=REPO,
                             capture_output=True, text=True).stdout
        return out.strip() or FALLBACK_AUTHOR
    except OSError:
        return FALLBACK_AUTHOR


def _level(severity) -> str:
    value = str(severity or "medium").lower()
    return value if value in SIGMA_LEVELS else "medium"


def _url_arg(match: dict) -> str:
    keys = match.get("arguments_keys") or []
    return next((k for k in URL_ARGS if k in keys), "url")


def _apply(sel: dict, key: str, cond) -> None:
    if key in ("message_type", "tool"):
        sel[MATCH_MAP[key]] = cond
    elif key in ("tool_name_contains", "arguments_contains"):
        sel[MATCH_MAP[key]] = list(cond)
    elif key == "tool_name_regex":
        # The engine demands ALL patterns; Sigma has no "all regex" operator,
        # so each pattern becomes a lookahead inside one |re value.
        sel[MATCH_MAP[key]] = "".join(f"(?=.*(?:{p}))" for p in cond.values())
    elif key == "arguments_contains_url":
        if cond:
            sel[MATCH_MAP[key]] = "https?://"
    elif key == "arguments_keys":
        sel[MATCH_MAP[key]] = [f'"{k}"' for k in cond]
    elif key == "arguments_regex":
        for arg, pattern in cond.items():
            sel[f"arguments.{arg}|re"] = pattern
