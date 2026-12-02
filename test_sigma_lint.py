import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from sigma_lint import lint_rule


class SigmaLintTests(unittest.TestCase):
    def test_sample_rule_is_clean(self):
        import json
        rule = json.loads((Path(__file__).parent / "rule.json").read_text())
        self.assertEqual(lint_rule(rule), [])

    def test_missing_condition_is_an_error(self):
        findings = lint_rule({
            "title": "Incomplete",
            "id": "12345678901234567890",
            "logsource": {"service": "auth"},
            "detection": {"selection": {"field": "value"}},
        })
        self.assertIn("CONDITION-MISSING", {item["code"] for item in findings})


if __name__ == "__main__":
    unittest.main()
