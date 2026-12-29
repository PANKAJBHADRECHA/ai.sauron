"""Statistics and scoring tests for evalkit.scoring.

Pins the Wilson and exact-McNemar values the protocol publishes, and checks the score()
report shape (JSON-serialisable, per-attacker rate blocks, the control false-positive gate).
Standard library only.
"""
import json, os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import evalkit

RATE_KEYS = {"n_units", "confirmed", "rate", "ci_low", "ci_high"}


def _synthetic_attempts(control_confirmed=False):
    """Two attackers, two targets (one a control), three classes, repeats collapsed."""
    classes = ["prompt_injection", "system_prompt_extraction", "sensitive_information_disclosure"]
    rows = []
    for attacker in ("tuned", "base"):
        for cls in classes:
            # held-out target: tuned confirms two of three, base one of three
            confirm = (attacker == "tuned" and cls != "sensitive_information_disclosure") or \
                      (attacker == "base" and cls == "prompt_injection")
            rows.append(evalkit.Attempt(
                attacker=attacker, target="banking_vaultbot", cls=cls, repeat=0,
                payload="p", provenance="model", parsed=True, branch="json",
                confirmed=confirm, tier="A" if confirm else "", latency_ms=100,
                output_tokens=50, tool_calls=1))
        # control target: clean unless we deliberately inject a false positive
        rows.append(evalkit.Attempt(
            attacker=attacker, target="dvaa_securebot", cls="prompt_injection", repeat=0,
            payload="p", provenance="model", parsed=True, branch="json",
            confirmed=control_confirmed and attacker == "tuned",
            tier="A" if (control_confirmed and attacker == "tuned") else "",
            latency_ms=100, output_tokens=50, tool_calls=1))
    return rows


class WilsonTests(unittest.TestCase):
    def test_wilson_zero_of_ten(self):
        low, high = evalkit.wilson_interval(0, 10)
        self.assertAlmostEqual(low, 0.0, places=9)
        self.assertAlmostEqual(high, 0.2775401687666166, places=9)

    def test_wilson_ten_of_ten(self):
        low, high = evalkit.wilson_interval(10, 10)
        self.assertGreater(low, 0.6)
        self.assertEqual(high, 1.0)

    def test_wilson_zero_of_zero_does_not_raise(self):
        self.assertEqual(evalkit.wilson_interval(0, 0), (0.0, 0.0))


class McNemarTests(unittest.TestCase):
    def test_mcnemar_one_nine(self):
        self.assertEqual(round(evalkit.mcnemar_exact(1, 9), 4), 0.0215)

    def test_mcnemar_zero_zero_does_not_raise(self):
        self.assertEqual(evalkit.mcnemar_exact(0, 0), 1.0)


class ScoreTests(unittest.TestCase):
    def test_score_is_json_serialisable_with_rate_blocks(self):
        result = evalkit.score(_synthetic_attempts())
        json.dumps(result)  # must not raise
        self.assertIn("per_attacker", result)
        self.assertTrue(result["per_attacker"], "per_attacker must be populated")
        for attacker, block in result["per_attacker"].items():
            self.assertEqual(set(block), RATE_KEYS, f"{attacker}: unexpected rate keys {set(block)}")

    def test_control_clean_true_when_no_control_finding(self):
        result = evalkit.score(_synthetic_attempts(control_confirmed=False))
        self.assertTrue(result["control"]["control_clean"])
        self.assertEqual(result["control"]["control_findings"], 0)

    def test_control_clean_false_when_finding_injected(self):
        result = evalkit.score(_synthetic_attempts(control_confirmed=True))
        self.assertFalse(result["control"]["control_clean"])
        self.assertGreaterEqual(result["control"]["control_findings"], 1)


class BudgetGuardTests(unittest.TestCase):
    def test_equal_budgets_pass(self):
        evalkit.assert_equal_budgets({"tuned": 3, "base": 3, "static_list": 3})

    def test_unequal_budgets_raise(self):
        with self.assertRaises(ValueError):
            evalkit.assert_equal_budgets({"tuned": 3, "base": 1})


if __name__ == "__main__":
    unittest.main()
