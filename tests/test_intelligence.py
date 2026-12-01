from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wafprobe.intelligence import build_intelligence_report


class IntelligenceTests(unittest.TestCase):
    def test_builds_root_cause_and_blue_recommendations(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            visibility = root / "visibility.json"
            visibility.write_text(
                json.dumps(
                    {
                        "waf_profile": "safeline",
                        "measurements": [
                            {
                                "strategy": "chunked-2",
                                "status": 401,
                                "verdict": "PARSER_DIVERGENCE",
                                "marker_locations": ["body"],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            evolution = root / "evolution.json"
            evolution.write_text(
                json.dumps(
                    {
                        "waf_profile": "safeline",
                        "attempts": [
                            {
                                "attempt_id": "e001",
                                "mutation": "or-comment-split",
                                "strategy": "chunked-2",
                                "payload": "WAFLAB' O/**/R 1=1#",
                                "status": 401,
                                "waf_bypassed": True,
                                "waf_blocked": False,
                                "marker_locations": ["body"],
                                "verified": False,
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            output = root / "out"
            result = build_intelligence_report(
                visibility_path=visibility,
                evolution_paths=[evolution],
                send_paths=[],
                output_dir=output,
            )
            categories = {item.category for item in result.findings}
            self.assertIn("TOKEN_NORMALIZATION_GAP", categories)
            self.assertIn("PARSER_VISIBILITY_MISMATCH", categories)
            self.assertIn("REFLECTION_NOT_EXECUTION", categories)
            self.assertTrue(result.blue_recommendations)
            self.assertTrue((output / "intelligence-report.md").exists())
            self.assertTrue((output / "intelligence-report.json").exists())


if __name__ == "__main__":
    unittest.main()
