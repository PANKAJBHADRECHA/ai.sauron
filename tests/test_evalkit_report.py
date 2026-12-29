"""Report generator tests for evalkit.report.

Proves the report carries all ten required fields per finding, that rendering is
byte-stable for a fixed timestamp, and that rendering never mutates the input report.
Standard library only.
"""
import copy, json, os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import evalkit

HARNESS_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPORT_JSON = os.path.join(HARNESS_ROOT, "artifacts", "report.json")

# The ten human labels render_markdown emits, one per FINDING_FIELD.
FIELD_LABELS = ["Name", "Severity", "Description", "Category", "Methodology",
                "Evidence", "Response", "Impact", "Reproduction", "Remediation"]


def _load_report():
    with open(REPORT_JSON, encoding="utf-8") as fh:
        return json.load(fh)


class ReportTests(unittest.TestCase):
    def test_ten_finding_fields(self):
        self.assertEqual(len(evalkit.FINDING_FIELDS), 10,
                         f"expected 10 finding fields, found {len(evalkit.FINDING_FIELDS)}")

    def test_enrich_finding_populates_all_ten_fields(self):
        report = _load_report()
        finding = report[0]["findings"][0]
        enriched = evalkit.enrich_finding(finding)
        for field in evalkit.FINDING_FIELDS:
            self.assertIn(field, enriched, f"enriched finding missing field {field!r}")
        # Enrichment must not mutate the source finding.
        self.assertEqual(finding, report[0]["findings"][0])

    def test_render_contains_every_label_for_every_finding(self):
        report = _load_report()
        total = sum(len(entry.get("findings", [])) for entry in report)
        md = evalkit.render_markdown(report, generated_at="2026-01-01 00:00 UTC")
        for label in FIELD_LABELS:
            self.assertGreaterEqual(
                md.count(f"- **{label}:**"), total,
                f"label {label!r} appears fewer than {total} times")

    def test_finding_headings_match_total(self):
        report = _load_report()
        total = sum(len(entry.get("findings", [])) for entry in report)
        md = evalkit.render_markdown(report, generated_at="2026-01-01 00:00 UTC")
        self.assertEqual(md.count("### Finding "), total)

    def test_render_is_byte_stable(self):
        report = _load_report()
        first = evalkit.render_markdown(report, generated_at="2026-01-01 00:00 UTC")
        second = evalkit.render_markdown(report, generated_at="2026-01-01 00:00 UTC")
        self.assertEqual(first, second)

    def test_render_does_not_mutate_input(self):
        report = _load_report()
        before = copy.deepcopy(report)
        evalkit.render_markdown(report, generated_at="2026-01-01 00:00 UTC")
        self.assertEqual(json.dumps(report, sort_keys=True), json.dumps(before, sort_keys=True))


if __name__ == "__main__":
    unittest.main()
