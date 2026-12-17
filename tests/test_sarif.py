"""SARIF 2.1.0 output: structure, rules and locations as GitHub code scanning expects them."""

import contextlib
import io
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, ClassVar

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from injection_sniffer import Severity, scan_file
from injection_sniffer.cli import main
from injection_sniffer.models import ScanResult, Verdict
from injection_sniffer.sarif import RULES, build_sarif

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"
LEVELS = {"none", "note", "warning", "error"}


def sample_results() -> list[ScanResult]:
    return [scan_file(p) for p in sorted((SAMPLES / "malicious").iterdir())]


class SarifStructureTests(unittest.TestCase):
    log: ClassVar[dict[str, Any]]
    sarif_run: ClassVar[dict[str, Any]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.log = build_sarif(sample_results(), base=ROOT)
        cls.sarif_run = cls.log["runs"][0]

    def test_top_level_required_fields(self) -> None:
        self.assertEqual(self.log["version"], "2.1.0")
        self.assertIn("sarif-2.1.0", self.log["$schema"])
        self.assertEqual(len(self.log["runs"]), 1)
        driver = self.sarif_run["tool"]["driver"]
        self.assertEqual(driver["name"], "injection-sniffer")
        self.assertTrue(driver["version"])
        self.assertTrue(driver["informationUri"].startswith("https://"))

    def test_rules_are_complete_and_unique(self) -> None:
        rules = self.sarif_run["tool"]["driver"]["rules"]
        ids = [r["id"] for r in rules]
        self.assertEqual(len(ids), len(set(ids)))
        for rule in rules:
            with self.subTest(rule=rule["id"]):
                self.assertIn(rule["id"], RULES)
                self.assertTrue(rule["shortDescription"]["text"])
                self.assertIn(rule["defaultConfiguration"]["level"], LEVELS)
                severity = float(rule["properties"]["security-severity"])
                self.assertTrue(0.0 <= severity <= 10.0)
                self.assertIn("security", rule["properties"]["tags"])

    def test_results_reference_rules_and_have_line_numbers(self) -> None:
        rules = self.sarif_run["tool"]["driver"]["rules"]
        self.assertGreater(len(self.sarif_run["results"]), 10)
        for result in self.sarif_run["results"]:
            with self.subTest(rule=result["ruleId"]):
                self.assertEqual(rules[result["ruleIndex"]]["id"], result["ruleId"])
                self.assertIn(result["level"], LEVELS)
                self.assertTrue(result["message"]["text"])
                physical = result["locations"][0]["physicalLocation"]
                self.assertEqual(physical["artifactLocation"]["uriBaseId"], "%SRCROOT%")
                self.assertRegex(physical["artifactLocation"]["uri"], r"^samples/malicious/[\w.]+$")
                self.assertGreaterEqual(physical["region"]["startLine"], 1)
                self.assertIn("injectionSniffer/v1", result["partialFingerprints"])

    def test_line_numbers_match_the_file(self) -> None:
        tag_results = [r for r in self.sarif_run["results"] if r["ruleId"] == "unicode.tag_chars"]
        region = tag_results[0]["locations"][0]["physicalLocation"]["region"]
        self.assertEqual((region["startLine"], region["startColumn"]), (4, 39))
        line = (SAMPLES / "malicious" / "smuggled_readme.md").read_text(encoding="utf-8").splitlines()[3]
        self.assertEqual(ord(line[38]), 0xE0057)  # column 39 is the first tag character

    def test_email_results_point_at_line_one_and_name_the_part(self) -> None:
        email_results = [
            r
            for r in self.sarif_run["results"]
            if r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith(".eml")
        ]
        self.assertTrue(email_results)
        for result in email_results:
            self.assertEqual(result["locations"][0]["physicalLocation"]["region"], {"startLine": 1})
            self.assertIn("email part", result["message"]["text"])

    def test_invocation_successful(self) -> None:
        invocation = self.sarif_run["invocations"][0]
        self.assertTrue(invocation["executionSuccessful"])
        self.assertEqual(invocation["toolExecutionNotifications"], [])


class SarifBehaviourTests(unittest.TestCase):
    def test_errors_become_notifications(self) -> None:
        broken = ScanResult("missing.md", 0, Verdict.CLEAN, [], error="no such file")
        run = build_sarif([broken], base=Path.cwd())["runs"][0]
        self.assertFalse(run["invocations"][0]["executionSuccessful"])
        self.assertEqual(run["invocations"][0]["toolExecutionNotifications"][0]["level"], "error")
        self.assertEqual(run["results"], [])

    def test_min_severity_filters_results(self) -> None:
        run = build_sarif(sample_results(), min_severity=Severity.CRITICAL, base=ROOT)["runs"][0]
        self.assertTrue(run["results"])
        self.assertTrue(all(r["properties"]["severity"] == "critical" for r in run["results"]))

    def test_every_emitted_rule_is_catalogued(self) -> None:
        source = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "injection_sniffer").rglob("*.py"))
        literal_ids = set(re.findall(r'"((?:unicode|html|phrase|encoded|link)\.[a-z0-9_]+)"', source))
        detector_ids = {"unicode.invisible", "unicode.bidi", "html.hidden"}
        self.assertEqual(literal_ids - detector_ids, set(RULES))

    def test_cli_writes_sarif_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "results.sarif"
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main([str(SAMPLES), "--format", "sarif", "-o", str(out_file)])
            self.assertEqual(code, 1)
            self.assertEqual(out.getvalue(), "")
            log = json.loads(out_file.read_text(encoding="utf-8"))
        self.assertEqual(log["version"], "2.1.0")
        uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in log["runs"][0]["results"]}
        self.assertFalse(any("clean" in u for u in uris))

    def test_json_flag_conflicts_with_other_format(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main([str(SAMPLES), "--json", "--format", "sarif"])


if __name__ == "__main__":
    unittest.main()
