"""Rule scheduling: never test a rule against a line it cannot match.

v2 tested every rule against every trace line. Most rules pin a
``message_type`` and that key is exact equality, so a line whose type differs
can never satisfy the rule. This module builds, once per rule set, a mapping
from message_type to the rules that require it, plus a bucket of rules that do
not care. ``evaluate_all`` then walks one bucket per line.

Cross-line rules (``track_field``, ``tool_name_shadow``) are not per-line work
at all; they are listed separately and evaluated once per trace, exactly as
before. Order of results is preserved by the caller, which emits them in rule
order.

No new match semantics live here: this is a pure scheduling optimisation, and
tests/test_rule_index.py asserts it agrees with the unindexed loop on every
shipped trace.
"""
from __future__ import annotations

CROSS_KEYS = ("track_field", "tool_name_shadow", "provenance_contains")


class RuleIndex:
    """Buckets rules by the message_type they require."""

    __slots__ = ("rules", "buckets", "agnostic", "cross", "shadow", "provenance")

    def __init__(self, rules):
        self.rules = list(rules)
        self.buckets: dict[str, list] = {}
        self.agnostic: list = []
        self.cross: list = []
        self.shadow: list = []
        self.provenance: list = []
        for rule in self.rules:
            match = rule.match
            if "track_field" in match:
                self.cross.append(rule)
            elif "tool_name_shadow" in match:
                self.shadow.append(rule)
            elif "provenance_contains" in match:
                self.provenance.append(rule)
            elif isinstance(match.get("message_type"), str):
                self.buckets.setdefault(match["message_type"], []).append(rule)
            else:
                self.agnostic.append(rule)

    def for_line(self, entry: dict) -> tuple:
        """Rules that could fire on this line: its bucket, then the agnostic ones."""
        message_type = entry.get("message_type")
        if not isinstance(message_type, str):
            return ((), self.agnostic)
        return (self.buckets.get(message_type, ()), self.agnostic)
