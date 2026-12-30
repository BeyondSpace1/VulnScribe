import json
import unittest

from scripts.detection_benchmark import benchmark, score


class BenchmarkTests(unittest.TestCase):
    def test_wrong_rule_counts_as_miss_and_extra(self):
        report = score([("a", {"one", "two"}, {"one", "three"})])
        self.assertEqual(report["micro"], {
            "tp": 1, "fp": 1, "fn": 1, "precision": 0.5, "recall": 0.5,
        })
        self.assertIsNone(report["rules"]["two"]["precision"])
        self.assertIsNone(report["rules"]["three"]["recall"])

    def test_reject_empty_or_repeated_cases(self):
        row = ("same", set(), set())
        for rows in ([], [row, row]):
            with self.assertRaises(ValueError):
                score(rows)

    def test_v1_baseline(self):
        report = benchmark()
        self.assertEqual(report["cases"], 64)
        self.assertEqual(len(report["rules"]), 16)
        self.assertEqual(report["micro"]["tp"] + report["micro"]["fn"], 35)
        self.assertNotIn("SYNTHETIC_CHECK", json.dumps(report))
        known = {
            ("php/VS-PHP-001/3", "VS-PHP-001", "fp"),
            ("php/VS-PHP-001/4", "VS-PHP-001", "fp"),
            ("php/VS-PHP-002/4", "VS-PHP-002", "fp"),
            ("php/VS-PHP-003/4", "VS-PHP-003", "fp"),
            ("javascript/VS-JS-002/2", "VS-JS-002", "fn"),
            ("javascript/VS-JS-002/3", "VS-JS-002", "fp"),
            ("go/VS-GO-001/2", "VS-GO-001", "fn"),
            ("go/VS-GO-001/4", "VS-GO-001", "fp"),
        }
        actual = {(e["case"], e["rule"], e["error"]) for e in report["errors"]}
        self.assertFalse(actual - known, actual - known)
