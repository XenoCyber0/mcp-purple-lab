"""v2.1 rule-index tests: bucketing must never change an answer.

The engine now tests a line only against rules whose message_type it carries.
That is safe because message_type is exact equality, but "safe by argument" is
not proof, so this module compares the indexed loop against a deliberately
naive one (every rule against every line) on every trace the lab produces.
"""
import glob
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
LAB = os.path.join(ROOT, "lab")
sys.path.insert(0, LAB)

import evaluate  # noqa: E402
from matching import arguments_text  # noqa: E402
from rule_index import RuleIndex  # noqa: E402
from trace import read_trace  # noqa: E402


def _traces():
    paths = sorted(glob.glob(os.path.join(ROOT, "out", "*.trace.jsonl")))
    if not paths:
        subprocess.run(
            [sys.executable, os.path.join(LAB, "summary.py")],
            cwd=ROOT, check=False, capture_output=True, timeout=600,
        )
        paths = sorted(glob.glob(os.path.join(ROOT, "out", "*.trace.jsonl")))
    return paths


def _unindexed(rules, trace):
    """The v2 loop, kept here as the oracle: every rule against every line."""
    args_texts = [arguments_text(entry) for entry in trace]
    return {rule.id: rule.evaluate(trace, args_texts) for rule in rules}


class RuleIndexTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rules = evaluate.load_rules(os.path.join(LAB, "rules"))
        cls.traces = _traces()

    def test_index_agrees_with_unindexed_loop(self):
        self.assertTrue(self.traces, "no traces were produced")
        for path in self.traces:
            trace = read_trace(path)
            indexed = {
                row["rule"]: row["trace_lines"]
                for row in evaluate.evaluate_all(self.rules, trace)
            }
            self.assertEqual(_unindexed(self.rules, trace), indexed, path)

    def test_every_rule_is_scheduled_exactly_once(self):
        index = RuleIndex(self.rules)
        scheduled = [rule.id for rule in index.agnostic]
        for bucket in index.buckets.values():
            scheduled.extend(rule.id for rule in bucket)
        scheduled.extend(rule.id for rule in index.cross)
        scheduled.extend(rule.id for rule in index.shadow)
        scheduled.extend(rule.id for rule in index.provenance)
        self.assertEqual(sorted(scheduled), sorted(rule.id for rule in self.rules))

    def test_typed_rule_is_not_offered_a_foreign_line(self):
        index = RuleIndex(self.rules)
        foreign = {
            "message_type": "notification/unrelated",
            "tool": "x",
            "arguments": {},
        }
        bucket, agnostic = index.for_line(foreign)
        self.assertEqual([], [rule.id for rule in bucket])
        for rule in agnostic:
            self.assertNotIn("message_type", rule.match)

    def test_results_keep_rule_order(self):
        trace = read_trace(self.traces[0])
        rows = evaluate.evaluate_all(self.rules, trace)
        self.assertEqual([row["rule"] for row in rows],
                         [rule.id for rule in self.rules])


if __name__ == "__main__":
    unittest.main()
