import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from log_analyzer import analyze_lines, main, parse_line, render_text


SAMPLE = '192.0.2.10 - - [10/Oct/2026:13:55:36 +0000] "POST /login?next=%2Fhome HTTP/1.1" 401 128 "-" "ExampleAgent/1.0"'


class ParseLineTests(unittest.TestCase):
    def test_parses_combined_record_and_strips_query_from_path(self):
        record = parse_line(SAMPLE)
        self.assertIsNotNone(record)
        self.assertEqual(record.ip, "192.0.2.10")
        self.assertEqual(record.request, "POST /login?next=%2Fhome HTTP/1.1")
        self.assertEqual(record.status, 401)
        self.assertEqual(record.method, "POST")
        self.assertEqual(record.path, "/login")

    def test_parses_ipv6_and_absolute_request_target(self):
        line = '2001:db8::1 - - [10/Oct/2026:13:55:36 +0000] "get https://example.test/a?q=1 HTTP/1.1" 200 12'
        record = parse_line(line)
        self.assertEqual(record.ip, "2001:db8::1")
        self.assertEqual(record.method, "GET")
        self.assertEqual(record.path, "/a")

    def test_rejects_malformed_absolute_url_without_raising(self):
        line = '192.0.2.10 - - [10/Oct/2026:13:55:36 +0000] "GET http://[::1 HTTP/1.1" 400 12'
        self.assertIsNone(parse_line(line))

    def test_handles_missing_request_line(self):
        line = '192.0.2.11 - - [10/Oct/2026:13:55:36 +0000] "-" 200 12'
        record = parse_line(line)
        self.assertIsNone(record.method)
        self.assertIsNone(record.path)

    def test_rejects_malformed_and_impossible_status_lines(self):
        self.assertIsNone(parse_line("not an access log"))
        self.assertIsNone(parse_line(SAMPLE.replace("401", "999")))


class AnalyzeLinesTests(unittest.TestCase):
    def test_malformed_request_target_is_counted_as_unrecognized(self):
        bad_target = '192.0.2.10 - - [10/Oct/2026:13:55:36 +0000] "GET http://[::1 HTTP/1.1" 400 12'
        report = analyze_lines([SAMPLE, bad_target])

        self.assertEqual(report["total_lines"], 2)
        self.assertEqual(report["parsed_records"], 1)
        self.assertEqual(report["malformed_lines"], 1)

    def test_counts_statuses_classes_paths_methods_and_thresholded_failures(self):
        lines = [SAMPLE] * 3 + [
            SAMPLE.replace("192.0.2.10", "198.51.100.5").replace("POST /login?next=%2Fhome HTTP/1.1", "GET / HTTP/1.1").replace("401 128", "200 512"),
            SAMPLE.replace("192.0.2.10", "203.0.113.10").replace("401 128", "503 12"),
            "malformed line",
        ]
        report = analyze_lines(lines, threshold=3, top=2)

        self.assertEqual(report["total_lines"], 6)
        self.assertEqual(report["parsed_records"], 5)
        self.assertEqual(report["malformed_lines"], 1)
        self.assertEqual(report["status_counts"], {"200": 1, "401": 3, "503": 1})
        self.assertEqual(report["status_classes"], {"2xx": 1, "3xx": 0, "4xx": 3, "5xx": 1})
        self.assertEqual(report["auth_failure_sources"], [{"ip": "192.0.2.10", "count": 3}])
        self.assertEqual(report["top_paths"][0], {"value": "/login", "count": 4})
        self.assertEqual(report["top_methods"][0], {"value": "POST", "count": 4})
        self.assertEqual(len(report["top_clients"]), 2)

    def test_empty_input_returns_empty_stable_report(self):
        report = analyze_lines([])
        self.assertEqual(report["parsed_records"], 0)
        self.assertEqual(report["status_counts"], {})
        self.assertEqual(report["top_paths"], [])
        self.assertEqual(report["auth_failure_sources"], [])
        self.assertIn("Top clients:\n  none", render_text(report))

    def test_rejects_non_positive_threshold_and_top_limit(self):
        with self.assertRaises(ValueError):
            analyze_lines([], threshold=0)
        with self.assertRaises(ValueError):
            analyze_lines([], top=0)


class MainTests(unittest.TestCase):
    def test_json_output_is_valid_and_contains_summary(self):
        with tempfile.TemporaryDirectory() as directory:
            logfile = Path(directory) / "access.log"
            logfile.write_text(SAMPLE + "\n", encoding="utf-8")
            output = io.StringIO()
            with redirect_stdout(output):
                code = main([str(logfile), "--format", "json", "--threshold", "1"])
        self.assertEqual(code, 0)
        report = json.loads(output.getvalue())
        self.assertEqual(report["parsed_records"], 1)
        self.assertEqual(report["top_paths"], [{"value": "/login", "count": 1}])

    def test_missing_file_returns_error_code(self):
        output = io.StringIO()
        with redirect_stderr(output):
            code = main(["/a/path/that/does/not/exist/access.log"])
        self.assertEqual(code, 2)
        self.assertIn("cannot read log file", output.getvalue())

    def test_rejects_invalid_cli_options(self):
        output = io.StringIO()
        with redirect_stderr(output):
            code = main(["sample-access.log", "--threshold", "0"])
        self.assertEqual(code, 2)
        self.assertIn("threshold must be at least 1", output.getvalue())


if __name__ == "__main__":
    unittest.main()
