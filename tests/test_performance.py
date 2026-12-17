"""Guard against super-linear (ReDoS-style) behaviour on hostile input.

The scanner runs on untrusted documents, so a regex that backtracks
quadratically is a denial-of-service bug. Each case below used to take tens of
seconds (or minutes) at this size; linear code finishes in well under a second.
The time budget is generous so slow CI runners do not cause flaky failures.
"""

import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from injection_sniffer import scan_text

SIZE = 60_000
BUDGET_SECONDS = 5.0


class LinearTimeTests(unittest.TestCase):
    def assert_fast(self, text: str, kind: str = "text") -> None:
        start = time.perf_counter()
        scan_text(text, kind=kind)
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, BUDGET_SECONDS, f"scan took {elapsed:.1f}s for {len(text)} chars")

    def test_many_blank_lines(self) -> None:
        self.assert_fast(" \n" * SIZE)

    def test_spaced_letters_without_terminator(self) -> None:
        self.assert_fast("a " * SIZE + "ab")

    def test_repeated_phrase_prefixes(self) -> None:
        self.assert_fast("ignore the the " * (SIZE // 10))
        self.assert_fast("1gn0r3 4ll 4ll " * (SIZE // 10))

    def test_brace_free_style_block(self) -> None:
        self.assert_fast("<style>" + "a" * SIZE + "</style><p>x</p>", kind="html")

    def test_unterminated_css_comments(self) -> None:
        self.assert_fast("<style>" + "/* " * (SIZE // 3) + "</style>", kind="html")

    def test_long_zero_length_value(self) -> None:
        self.assert_fast('<p style="height:' + "0" * SIZE + 'x;overflow:hidden">x</p>', kind="html")


if __name__ == "__main__":
    unittest.main()
