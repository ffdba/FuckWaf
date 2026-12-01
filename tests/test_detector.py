from __future__ import annotations

import unittest

from wafprobe.detector import analyze_response
from wafprobe.model import HttpResponse


class DetectorTests(unittest.TestCase):
    def test_marks_waf_bypass_with_bad_backend_response_separately(self) -> None:
        baseline = HttpResponse(200, "OK", [], b"normal product page", 1.0)
        response = HttpResponse(500, "Error", [], b"SQL syntax error", 1.0)
        analysis = analyze_response(
            response,
            baseline=baseline,
            control_blocked=True,
            needles=["1 AND 1=1"],
        )
        self.assertEqual(analysis.verdict, "WAF_BYPASS_ONLY")
        self.assertEqual(analysis.confidence, 55)


if __name__ == "__main__":
    unittest.main()
