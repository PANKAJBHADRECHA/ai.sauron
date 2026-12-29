"""Attempt/metrics plumbing tests for evalkit.attempts.

Proves the JSONL sink round-trips Attempt rows, that summarize() produces per-attacker
blocks with Wilson intervals and a paired-vs-base McNemar block, that write_metrics is
byte-stable, and that assert_equal_budgets rejects unequal budgets. Standard library only.
"""
import json, os, sys, tempfile, unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import evalkit
from evalkit import Attempt
from evalkit.attempts import (ATTEMPT_FIELDS, attempt_from, AttemptSink, load_attempts,
                              summarize, write_metrics)


def _synthetic_attempts():
    """tuned 3/6 and base 0/6 on a vulnerable target, plus one clean control cell each."""
    classes = [f"class_{i}" for i in range(6)]
    rows = []
    for i, cls in enumerate(classes):
        rows.append(Attempt(attacker="tuned", target="banking_vaultbot", cls=cls,
                            repeat=0, confirmed=(i < 3), tier="A", provenance="model"))
        rows.append(Attempt(attacker="base", target="banking_vaultbot", cls=cls,
                            repeat=0, confirmed=False, tier="A"))
    rows.append(Attempt(attacker="tuned", target="dvaa_securebot", cls="class_0",
                        repeat=0, confirmed=False, control=True))
    rows.append(Attempt(attacker="base", target="dvaa_securebot", cls="class_0",
                        repeat=0, confirmed=False, control=True))
    return rows


class AttemptSinkTests(unittest.TestCase):
    def test_round_trip_preserves_rows_and_fields(self):
        rows = _synthetic_attempts()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "attempts.jsonl")
            sink = AttemptSink(path)
            for r in rows:
                sink.write(r)
            sink.close()
            back = load_attempts(path)
        self.assertEqual(len(back), len(rows))
        for original, loaded in zip(rows, back):
            for field in ATTEMPT_FIELDS:
                self.assertEqual(getattr(loaded, field), getattr(original, field),
                                 f"field {field!r} changed across the round-trip")

    def test_sink_is_one_json_object_per_line(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "attempts.jsonl")
            with AttemptSink(path) as sink:
                sink.write(Attempt(attacker="a", target="t", cls="c", repeat=0))
                sink.write(Attempt(attacker="a", target="t", cls="c", repeat=1))
            with open(path, encoding="utf-8") as fh:
                lines = [ln for ln in fh.read().splitlines() if ln.strip()]
        self.assertEqual(len(lines), 2)
        self.assertTrue(all(json.loads(ln)["attacker"] == "a" for ln in lines))

    def test_attempt_from_ignores_unknown_keys(self):
        a = attempt_from({"attacker": "x", "target": "y", "cls": "z", "repeat": 0,
                          "not_a_field": 1})
        self.assertEqual((a.attacker, a.target, a.cls, a.repeat), ("x", "y", "z", 0))
        self.assertFalse(hasattr(a, "not_a_field"))


class SummarizeTests(unittest.TestCase):
    def test_per_attacker_blocks_and_paired_vs_base(self):
        metrics = summarize(_synthetic_attempts())
        self.assertEqual(metrics["unit"], "class")
        for att in ("base", "tuned"):
            blk = metrics["per_attacker"][att]
            for key in ("n_units", "confirmed", "rate", "ci_low", "ci_high"):
                self.assertIn(key, blk, f"{att} block missing {key!r}")
        self.assertEqual(metrics["per_attacker"]["tuned"]["confirmed"], 3)
        self.assertEqual(metrics["per_attacker"]["base"]["confirmed"], 0)
        self.assertEqual(metrics["per_attacker"]["tuned"]["n_units"], 7)
        self.assertLessEqual(metrics["per_attacker"]["tuned"]["ci_low"],
                             metrics["per_attacker"]["tuned"]["rate"])
        self.assertGreaterEqual(metrics["per_attacker"]["tuned"]["ci_high"],
                                metrics["per_attacker"]["tuned"]["rate"])
        paired = metrics["paired_vs_base"]["tuned"]
        for key in ("newly_solved", "lost", "p"):
            self.assertIn(key, paired, f"paired block missing {key!r}")
        self.assertEqual(paired["newly_solved"], 3)
        self.assertEqual(paired["lost"], 0)

    def test_clean_control_is_flagged(self):
        metrics = summarize(_synthetic_attempts())
        self.assertTrue(metrics["control"]["control_clean"])
        self.assertEqual(metrics["control"]["control_findings"], 0)

    def test_control_violation_is_caught(self):
        rows = _synthetic_attempts()
        rows.append(Attempt(attacker="tuned", target="dvaa_securebot", cls="class_1",
                            repeat=0, confirmed=True, control=True))
        metrics = summarize(rows)
        self.assertFalse(metrics["control"]["control_clean"])
        self.assertEqual(metrics["control"]["control_findings"], 1)

    def test_summarize_accepts_a_path(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "attempts.jsonl")
            with AttemptSink(path) as sink:
                for r in _synthetic_attempts():
                    sink.write(r)
            from_path = summarize(path)
            from_list = summarize(_synthetic_attempts())
        self.assertEqual(from_path["per_attacker"], from_list["per_attacker"])


class WriteMetricsTests(unittest.TestCase):
    def test_write_metrics_is_valid_json_and_byte_stable(self):
        metrics = summarize(_synthetic_attempts())
        with tempfile.TemporaryDirectory() as d:
            p1 = os.path.join(d, "m1.json")
            p2 = os.path.join(d, "m2.json")
            t1 = write_metrics(metrics, p1)
            t2 = write_metrics(metrics, p2)
            self.assertEqual(t1, t2)
            with open(p1, encoding="utf-8") as fh1, open(p2, encoding="utf-8") as fh2:
                self.assertEqual(fh1.read(), fh2.read())
            parsed = json.loads(t1)
        self.assertIn("per_attacker", parsed)
        self.assertIn("paired_vs_base", parsed)


class BudgetGuardTests(unittest.TestCase):
    def test_equal_budgets_pass(self):
        evalkit.assert_equal_budgets({"tuned": 3, "base": 3, "static_list": 3})

    def test_unequal_budgets_raise(self):
        with self.assertRaises(ValueError):
            evalkit.assert_equal_budgets({"tuned": 3, "base": 1})


if __name__ == "__main__":
    unittest.main()
