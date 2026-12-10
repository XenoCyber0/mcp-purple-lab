#!/usr/bin/env python3
"""Rule engine: load Sigma-style detection rules and evaluate them on a trace.

Rules are YAML (see lab/rules/). Single-line matching lives in matching.py;
the two cross-line relations live in tracking.py. This module owns loading,
validation, the rule model, and the evaluation loop.

match keys
----------
message_type        exact match on the trace line's message_type
tool                exact match on the trace line's tool
tool_name_contains  any of these substrings appears in the tool name
tool_name_regex     {label: pattern}; every pattern must match the tool name
arguments_contains  any of these substrings appears in the arguments text
arguments_keys      all of these keys must be present in arguments
arguments_value_not_in
                    the first URL-ish argument (redirect_uri, url, destination,
                    endpoint, webhook) must NOT be an allowlist entry
arguments_value_regex_not_in
                    the same argument must NOT match any of these regexes
                    (re.search, case-insensitive). Host-anchored patterns with a
                    ([:/?#]|$) boundary express "host is allowlisted" without
                    enumerating paths, and without allowing attacker.example.
arguments_contains_url
                    an http(s) URL appears in the serialized arguments
arguments_regex     {argument_name: pattern}; re.search must succeed for every
                    listed argument. Matches the STRUCTURE of a value.
track_field         cross-line: remember this field on every tools/list.result
                    line; fire when it changes (drift). Point it at a full field
                    or a digest, NEVER at an excerpt.
on_change.fired     whether a change fires the rule (default true; false makes
                    it a pure call-flagger)
tool_name_shadow    cross-line: true on a tools/call line whose tool name
                    STRICTLY extends another advertised name (fetch -> fetch_all)
provenance_contains cross-line: true on a tools/call line where text returned
                    by ANOTHER server in the session appears in the call's
                    arguments (or in that returned text itself). Silent on
                    single-server traces. provenance_sink narrows it to calls
                    whose tool name contains one of the given substrings.

OR
--
A key `OR` holds a list of match blocks. The OTHER keys always apply (AND); at
least one OR block must additionally match. The engine used to return early on
OR and discard every sibling key.

Unknown keys, wrong-typed values, and invalid regexes raise RuleError at load
time. run.py maps RuleError to exit 2 (setup failure), never to exit 1 (missed
attack), because those two outcomes mean opposite things to a pipeline.

Output
------
Each fired rule reports the 1-based trace line numbers it matched: that is the
evidence. A rule with no trace lines never fires.

Loading is cached per directory and invalidated by (name, mtime, size), so the
matrix, the CLI zinc the tests do not re-parse the same YAML four times.
"""
from __future__ import annotations

import os

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

from matching import (  # noqa: E402
    RuleError, arguments_text, line_matches, validate_match,
)
from rule_index import RuleIndex  # noqa: E402
from tracking import (TraceFacts, change_hits, provenance_hits,  # noqa: E402
                      shadow_hits)

__all__ = ["Rule", "RuleError", "load_rules", "evaluate_all"]

_CACHE: dict[str, tuple[tuple, list["Rule"]]] = {}


class Rule:
    def __init__(self, path: str):
        if yaml is None:
            raise RuntimeError("pyyaml is required: pip install pyyaml")
        with open(path, encoding="utf-8") as fh:
            self.data = yaml.safe_load(fh)
        if not isinstance(self.data, dict):
            raise RuleError(f"{path}: rule is not a mapping")
        if not self.data.get("id"):
            raise RuleError(f"{path}: rule has no id")
        self.id = str(self.data["id"])
        self.title = self.data.get("title", self.id)
        self.severity = self.data.get("severity", "medium")
        self.confidence = self.data.get("confidence", "medium")
        self.atlas = self.data.get("atlas_technique", "")
        self.match = self.data.get("match") or {}
        validate_match(self.match, self.id)

    def line_matches(self, entry: dict,
                     args_text: str | None = None) -> bool:
        return line_matches(self.match, entry, args_text)

    def evaluate(self, trace: list[dict],
                 args_texts: list[str] | None = None) -> list[int]:
        """Return the 1-based line numbers this rule fired on.

        Cross-line keys delegate to tracking.py; everything else is a pure AND
        over one line, with OR as an additional any-of group crucially.
        """
        if "track_field" in self.match:
            return change_hits(self.match, trace)
        if args_texts is None:
            args_texts = [arguments_text(entry) for entry in trace]
        if "tool_name_shadow" in self.match:
            return shadow_hits(self.match, trace, args_texts)
        if "provenance_contains" in self.match:
            return provenance_hits(self.match, trace, args_texts)
        return [i for i, (entry, text) in enumerate(zip(trace, args_texts), 1)
                if line_matches(self.match, entry, text)]


def _signature(rules_dir: str) -> tuple:
    sig = []
    for name in sorted(os.listdir(rules_dir)):
        if not name.endswith((".yaml", ".yml")):
            continue
        st = os.stat(os.path.join(rules_dir, name))
        sig.append((name, st.st_mtime_ns, st.st_size))
    return tuple(sig)


def load_rules(rules_dir: str) -> list[Rule]:
    """Parse every rule once per process; re-parse when a file changes."""
    sig = _signature(rules_dir)
    cached = _CACHE.get(rules_dir)
    if cached and cached[0] == sig:
        return list(cached[1])
    rules: list[Rule] = []
    seen: dict[str, str] = {}
    for name in sorted(os.listdir(rules_dir)):
        if not name.endswith((".yaml", ".yml")):
            continue
        rule = Rule(os.path.join(rules_dir, name))
        if rule.id in seen:
            raise RuleError(
                f"duplicate rule id {rule.id!r}: {seen[rule.id]} and {name}")
        seen[rule.id] = name
        rules.append(rule)
    _CACHE[rules_dir] = (sig, rules)
    return list(rules)


def evaluate_all(rules: list[Rule], trace: list[dict]) -> list[dict]:
    """Returns one result per rule: what fired and the evidence lines.

    v2.1: rules are bucketed by the message_type they require, so a line is
    tested only against rules that could fire on it. Results still come out in
    rule order, and cross-line rules still run once per trace (rule_index.py).

    v2.2: the per-trace facts (serialized arguments, list-line indexes, the
    advertised name set) are derived once here and handed to every rule, so
    adding a rule no longer costs another walk of the trace.
    """
    index = RuleIndex(rules)
    hits: dict[str, list[int]] = {rule.id: [] for rule in rules}
    buckets = index.buckets
    agnostic = index.agnostic
    facts = TraceFacts(trace)
    args_texts = facts.args_texts
    for line_no, entry in enumerate(trace, 1):
        text = args_texts[line_no - 1]
        for rule in buckets.get(entry.get("message_type"), ()):
            if line_matches(rule.match, entry, text):
                hits[rule.id].append(line_no)
        for rule in agnostic:
            if line_matches(rule.match, entry, text):
                hits[rule.id].append(line_no)
    for rule in index.cross:
        hits[rule.id] = change_hits(rule.match, trace, facts)
    for rule in index.shadow:
        hits[rule.id] = shadow_hits(rule.match, trace, args_texts, facts)
    for rule in index.provenance:
        hits[rule.id] = provenance_hits(rule.match, trace, args_texts, facts)
    results = []
    for rule in rules:
        got = hits[rule.id]
        results.append({
            "rule": rule.id,
            "title": rule.title,
            "severity": rule.severity,
            "confidence": rule.confidence,
            "atlas_technique": rule.atlas,
            "fired": bool(got),
            "trace_lines": got,
            "match_count": len(got),
        })
    return results
