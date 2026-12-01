from __future__ import annotations

import unittest

from wafprobe.compare import compare_attempts
from wafprobe.report import AttemptReport


def _attempt(
    *,
    variant_id: str,
    verdict: str,
    body: str,
    status: int = 200,
) -> AttemptReport:
    return AttemptReport(
        variant_id=variant_id,
        category="encoding",
        description="double-url",
        tags=["double-url", "query", "waf:safeline"],
        request={},
        response={
            "status": status,
            "body_preview": body,
            "body_length": len(body),
        },
        analysis={"verdict": verdict, "confidence": 70},
    )


class CompareTests(unittest.TestCase):
    def test_detects_true_false_black_box_difference(self) -> None:
        true_attempt = _attempt(
            variant_id="v004",
            verdict="BYPASS_CANDIDATE",
            body="one product row with inventory count 25",
        )
        false_attempt = _attempt(
            variant_id="v004",
            verdict="BYPASS_CANDIDATE",
            body="no matching products",
        )
        pairs = compare_attempts([true_attempt], [false_attempt])
        self.assertEqual(len(pairs), 1)
        self.assertTrue(pairs[0].differential)
        self.assertGreaterEqual(pairs[0].confidence, 80)

    def test_same_response_is_not_a_differential(self) -> None:
        true_attempt = _attempt(
            variant_id="v004",
            verdict="PASSED_UNCONFIRMED",
            body="generic application page",
        )
        false_attempt = _attempt(
            variant_id="v004",
            verdict="PASSED_UNCONFIRMED",
            body="generic application page",
        )
        pairs = compare_attempts([true_attempt], [false_attempt])
        self.assertEqual(len(pairs), 1)
        self.assertFalse(pairs[0].differential)

    def test_blocked_side_is_not_a_positive_result(self) -> None:
        true_attempt = _attempt(
            variant_id="v004",
            verdict="BYPASS_CANDIDATE",
            body="one product row",
        )
        false_attempt = _attempt(
            variant_id="v004",
            verdict="BLOCKED",
            body="request blocked",
            status=403,
        )
        pairs = compare_attempts([true_attempt], [false_attempt])
        self.assertFalse(pairs[0].differential)
        self.assertEqual(pairs[0].confidence, 0)


if __name__ == "__main__":
    unittest.main()
