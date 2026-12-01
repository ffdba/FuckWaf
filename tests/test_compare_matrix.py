from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from wafprobe.compare_matrix import SQLI_PAIR_SETS, run_semantic_matrix
from wafprobe.engine import ScanOptions
from wafprobe.model import HttpRequest
from wafprobe.parameters import ParameterTarget


class CompareMatrixTests(unittest.TestCase):
    def test_semantic_pair_set_exists(self) -> None:
        pairs = SQLI_PAIR_SETS["semantic"]
        self.assertGreaterEqual(len(pairs), 4)
        self.assertEqual(pairs[0][0], "numeric-equality")

    def test_waf_evasion_pair_set_contains_semantic_variants(self) -> None:
        pairs = SQLI_PAIR_SETS["waf-evasion"]
        labels = {item[0] for item in pairs}
        self.assertGreaterEqual(len(pairs), 6)
        self.assertIn("comment-or", labels)
        self.assertIn("keyword-split", labels)
        self.assertIn("pipe-or", labels)
        self.assertIn("xor", labels)

    def test_matrix_stops_after_first_differential(self) -> None:
        fake_comparison = SimpleNamespace(
            best=SimpleNamespace(
                confidence=94,
                strategy_key="transport|gzip",
            ),
            report_paths={"markdown": "comparison.md"},
        )
        request = HttpRequest(
            scheme="http",
            method="GET",
            target="/product?id=1",
            headers=[("Host", "example.com")],
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch(
                "wafprobe.compare_matrix.run_comparison",
                return_value=fake_comparison,
            ) as mocked:
                result = run_semantic_matrix(
                    request=request,
                    target=ParameterTarget("id", "query"),
                    pair_set="semantic",
                    profile="quick",
                    output_dir=Path(temp_dir),
                    options=ScanOptions(
                        authorized=True,
                        allow_hosts={"example.com"},
                    ),
                )
            self.assertTrue(result.success)
            self.assertEqual(mocked.call_count, 1)
            self.assertTrue((Path(temp_dir) / "matrix.md").exists())


if __name__ == "__main__":
    unittest.main()
