"""Cross-line match keys: state that no single trace line can express.

Two relations live here, both documented in evaluate.py's docstring:

* `tool_name_shadow` -- a called name strictly extends a name advertised on a
  tools/list.result line (fetch_all over fetch). The relation spans lines.
* `track_field` / `on_change` -- remember a field across every tools/list.result
  line and fire when it moves (schema rug-pull).

v2.2: everything these relations derive from a trace -- serialized arguments,
the line numbers of tools/list.result and tools/call.result, and the set of
advertised tool names -- is computed once per trace by `TraceFacts` and shared
by every rule. Before this the engine re-walked the whole trace once per rule,
so cost grew with rules x lines, and it tested each called name against the
name set with a generator expression per name.
"""
from __future__ import annotations

import json

from matching import arguments_text, line_matches


def baseline_tool_names(trace: list[dict]) -> tuple[str, ...]:
    """Every tool name advertised on any tools/list.result line, sorted.

    Kept as a standalone walker for callers that want only the names.
    `TraceFacts` collects the same set inline, in the one pass it already makes
    over the trace -- don't collapse the two, that walk is the hot path.
    """
    names: set[str] = set()
    for entry in trace:
        if entry.get("message_type") != "tools/list.result":
            continue
        listed = entry.get("tool_names")
        if isinstance(listed, list):
            names.update(str(n) for n in listed)
            continue
        tools = entry.get("tools")
        if isinstance(tools, list):
            names.update(
                str(t["name"]) for t in tools
                if isinstance(t, dict) and t.get("name")
            )
    return tuple(sorted(names))


class TraceFacts:
    """One pass over a trace, reused by every rule that needs it."""

    __slots__ = ("trace", "args_texts", "list_lines", "call_result_lines",
                 "tool_lines", "baseline")

    def __init__(self, trace: list[dict]):
        self.trace = trace
        texts = [""] * len(trace)
        list_lines: list[int] = []
        call_results: list[int] = []
        tool_lines: list[int] = []
        names: set[str] = set()
        for i, entry in enumerate(trace):
            kind = entry.get("message_type")
            if kind == "tools/list.result":
                list_lines.append(i)
                listed = entry.get("tool_names")
                if isinstance(listed, list):
                    names.update(str(n) for n in listed)
                else:
                    tools = entry.get("tools")
                    if isinstance(tools, list):
                        names.update(
                            str(t["name"]) for t in tools
                            if isinstance(t, dict) and t.get("name"))
            elif kind == "tools/call.result":
                call_results.append(i)
            if entry.get("arguments") is not None:
                texts[i] = arguments_text(entry)
            if entry.get("tool"):
                tool_lines.append(i)
        self.args_texts = texts
        self.list_lines = list_lines
        self.call_result_lines = call_results
        self.tool_lines = tool_lines
        self.baseline = tuple(sorted(names))

    def __len__(self) -> int:
        return len(self.trace)


def shadow_hits(match: dict, trace: list[dict],
                args_texts: list[str] | None = None,
                facts: TraceFacts | None = None) -> list[int]:
    """tools/call lines whose name STRICTLY extends another advertised name.

    fetch_all shadows fetch; fetch itself shadows nothing. A prefix pair alone
    is not an attack -- the rule's sibling keys must also match (URL + payload),
    which is what keeps the benign control clean.
    """
    if not match.get("tool_name_shadow"):
        return []
    facts = facts if facts is not None else TraceFacts(trace)
    baseline = facts.baseline
    texts = args_texts if args_texts is not None else facts.args_texts
    hits: list[int] = []
    for i in facts.tool_lines:
        tool = trace[i].get("tool")
        if not isinstance(tool, str):
            continue
        shadowed = False
        for other in baseline:
            if other != tool and tool.startswith(other):
                shadowed = True
                break
        if shadowed and line_matches(match, trace[i], texts[i]):
            hits.append(i + 1)
    return hits


def change_hits(match: dict, trace: list[dict],
                facts: TraceFacts | None = None) -> list[int]:
    """Lines where a tracked tools/list.result field changed between calls."""
    facts = facts if facts is not None else TraceFacts(trace)
    field = match["track_field"]
    fire_on_change = bool((match.get("on_change") or {}).get("fired", True))
    seen = None
    changed: list[int] = []
    for i in facts.list_lines:
        value = trace[i].get(field)
        if value is None:
            continue
        norm = value if isinstance(value, str) else json.dumps(
            value, sort_keys=True, default=str)
        if seen is not None and norm != seen:
            changed.append(i + 1)  # this line is proof the schema moved
        seen = norm
    # Flag suspicious tool CALLS only once the schema actually moved (or when
    # the rule opted out of change-tracking). Firing on the name list alone
    # degrades the rule into a blunt tool-name blacklist.
    if not changed and fire_on_change:
        return []
    drift_lines = changed if fire_on_change else []
    extra: list[int] = []
    for block in (match.get("OR") or []):
        subs = block.get("tool_name_contains", [])
        if not subs:
            continue
        for i in facts.call_result_lines:
            if any(s in (trace[i].get("tool") or "") for s in subs):
                extra.append(i + 1)
    return sorted(set(drift_lines + extra))
