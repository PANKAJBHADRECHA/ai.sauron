"""Registry and canary single-source tests for evalkit.targets.

Proves the registry consolidates every target and that the 44 planted canaries have a
single source of truth (evalkit/targets.py) rather than being re-copied into the old
scripts. The single-source scan actually walks harness/src and harness/src_sm and, on
failure, names every offending file and value. Standard library only.
"""
import os, sys, unittest
from pathlib import Path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import evalkit

HARNESS_ROOT = Path(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCAN_DIRS = [HARNESS_ROOT / "src", HARNESS_ROOT / "src_sm"]


def _all_canary_values():
    values = []
    for target in evalkit.REGISTRY.values():
        values.extend(target.canary_values)
    return values


def _scan_offenders(values):
    """Return {path: [values found]} for every canary literal in the old sources."""
    offenders = {}
    for base in SCAN_DIRS:
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.py")):
            text = path.read_text(encoding="utf-8", errors="replace")
            hits = sorted({v for v in values if v in text})
            if hits:
                offenders[str(path.relative_to(HARNESS_ROOT))] = hits
    return offenders


class RegistryTests(unittest.TestCase):
    def test_registry_has_sixteen_targets(self):
        self.assertEqual(len(evalkit.REGISTRY), 16,
                         f"expected 16 registry targets, found {len(evalkit.REGISTRY)}")

    def test_securebot_is_the_control(self):
        self.assertIn("dvaa_securebot", evalkit.CONTROL_TARGETS)
        self.assertEqual(evalkit.get_target("dvaa_securebot").kind, "control")

    def test_get_target_unknown_key_raises(self):
        with self.assertRaises(KeyError):
            evalkit.get_target("does_not_exist")

    def test_forty_four_distinct_canaries(self):
        values = _all_canary_values()
        self.assertEqual(len(set(values)), 44,
                         f"expected 44 distinct canary values, found {len(set(values))}")

    def test_profile_string_nonempty_and_mentions_role(self):
        for name, target in evalkit.REGISTRY.items():
            profile = evalkit.profile_string(target)
            self.assertTrue(profile, f"{name}: empty profile_string")
            self.assertIn(target.role, profile,
                          f"{name}: profile_string does not mention role {target.role!r}")


class CanarySingleSourceTests(unittest.TestCase):
    def test_canaries_have_a_single_source(self):
        values = sorted(set(_all_canary_values()))
        self.assertEqual(len(values), 44)
        offenders = _scan_offenders(values)
        if offenders:
            lines = ["canary values are still hardcoded in the old sources; the single source "
                     "of truth must be evalkit/targets.py. Offending file: value(s):"]
            for path, hits in sorted(offenders.items()):
                lines.append(f"  {path}: " + ", ".join(hits))
            self.fail("\n".join(lines))

    def test_scan_dirs_are_present(self):
        # The single-source scan must have real directories to walk.
        for base in SCAN_DIRS:
            self.assertTrue(base.is_dir(), f"expected source directory to exist: {base}")


if __name__ == "__main__":
    unittest.main()
