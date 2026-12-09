import unittest

from log_analyzer import analyze_lines, parse_line


SAMPLE = '192.0.2.10 - - [10/Oct/2026:13:55:36 +0000] "POST /login HTTP/1.1" 401 128 "-" "ExampleAgent/1.0"'


class ParseLineTests(unittest.TestCase):
    def test_parses_combined_log_record(self):
        record = parse_line(SAMPLE)
        self.assertIsNotNone(record)
        self.assertEqual(record.ip, "192.0.2.10")
        self.assertEqual(record.request, "POST /login HTTP/1.1")
        self.assertEqual(record.status, 401)

    def test_rejects_malformed_record(self):
        self.assertIsNone(parse_line("not an access log"))


class AnalyzeLinesTests(unittest.TestCase):
    def test_counts_statuses_and_thresholded_auth_failures(self):
        lines = [SAMPLE] * 3 + [SAMPLE.replace("192.0.2.10", "198.51.100.5").replace("401", "200")]
        report = analyze_lines(lines, threshold=3)

        self.assertEqual(report["total_lines"], 4)
        self.assertEqual(report["parsed_records"], 4)
        self.assertEqual(report["status_counts"], {200: 1, 401: 3})
        self.assertEqual(report["auth_failure_sources"], [{"ip": "192.0.2.10", "count": 3}])

    def test_counts_malformed_lines(self):
        report = analyze_lines([SAMPLE, "broken line"], threshold=2)
        self.assertEqual(report["malformed_lines"], 1)

    def test_rejects_non_positive_threshold(self):
        with self.assertRaises(ValueError):
            analyze_lines([], threshold=0)


if __name__ == "__main__":
    unittest.main()
