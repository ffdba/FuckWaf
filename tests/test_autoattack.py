from __future__ import annotations

import unittest

from wafprobe.autoattack import plan_attacks
from wafprobe.model import HttpRequest
from wafprobe.semantics import analyze_request_semantics


class AutoAttackPlannerTests(unittest.TestCase):
    def _plan(self, target: str):
        request = HttpRequest(
            scheme="http",
            method="GET",
            target=target,
            headers=[("Host", "example.com")],
        )
        return plan_attacks(
            request,
            analyze_request_semantics(request),
            max_fields=2,
            max_families_per_field=2,
        )

    def test_file_parameter_plans_traversal(self) -> None:
        plan = self._plan("/file?name=safe.txt")
        self.assertEqual(plan.hypotheses[0].vuln, "traversal")
        self.assertEqual(plan.hypotheses[0].field, "name")

    def test_identifier_plans_sqli(self) -> None:
        plan = self._plan("/product?id=1")
        self.assertEqual(plan.hypotheses[0].vuln, "sqli")

    def test_search_plans_xss_before_sqli(self) -> None:
        plan = self._plan("/search?q=hello")
        self.assertEqual(
            [item.vuln for item in plan.hypotheses[:2]],
            ["xss", "sqli"],
        )

    def test_specialized_endpoint_parameters(self) -> None:
        self.assertEqual(self._plan("/fetch?url=http://x").hypotheses[0].vuln, "ssrf")
        self.assertEqual(self._plan("/cmd?cmd=hello").hypotheses[0].vuln, "cmd")
        self.assertEqual(self._plan("/render?tpl=hello").hypotheses[0].vuln, "ssti")

    def test_requested_type_overrides_inference(self) -> None:
        request = HttpRequest(
            scheme="http",
            method="GET",
            target="/product?id=1",
            headers=[("Host", "example.com")],
        )
        plan = plan_attacks(
            request,
            analyze_request_semantics(request),
            requested_field="id",
            requested_type="xss",
        )
        self.assertEqual([item.vuln for item in plan.hypotheses], ["xss"])


if __name__ == "__main__":
    unittest.main()
