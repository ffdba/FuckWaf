from __future__ import annotations

import unittest

from wafprobe.fingerprint import (
    deduplicate_fingerprints,
    fingerprint_response,
    is_blocked,
)
from wafprobe.model import HttpRequest, HttpResponse
from wafprobe.mutators import VariantFactory
from wafprobe.parameters import ParameterTarget
from wafprobe.wafprofiles import select_waf_profile


class ProductProfileTests(unittest.TestCase):
    def test_safeline_json_block_page_is_fingerprinted(self) -> None:
        response = HttpResponse(
            status=403,
            reason="Forbidden",
            headers=[("Content-Type", "application/json")],
            body=(
                b'{"code":403,"success":false,"message":"blocked by Chaitin '
                b'SafeLine Web Application Firewall","event_id":"abc123"}'
            ),
            elapsed_ms=10.0,
        )
        fingerprints = deduplicate_fingerprints(fingerprint_response(response))
        self.assertTrue(is_blocked(response))
        self.assertEqual(fingerprints[0].key, "safeline")
        self.assertEqual(select_waf_profile("auto", fingerprints).key, "safeline")

    def test_safeline_block_page_wins_over_aliyun_edge_headers(self) -> None:
        response = HttpResponse(
            status=403,
            reason="Forbidden",
            headers=[
                ("Server", "ESA"),
                ("X-Swift-Error", "orig response 4XX error"),
            ],
            body=(
                b'<link rel="icon" href="/.safeline/static/favicon.png">'
                b'<script>window.product_data = {"name_en":"SafeLine",'
                b'"link":"https://waf-ce.chaitin.cn/"};</script>'
            ),
            elapsed_ms=10.0,
        )
        fingerprints = deduplicate_fingerprints(fingerprint_response(response))
        self.assertEqual(select_waf_profile("auto", fingerprints).key, "safeline")

    def test_safeline_nonstandard_status_block_page_is_blocked(self) -> None:
        response = HttpResponse(
            status=468,
            reason="",
            headers=[("Content-Type", "text/html")],
            body=(
                b'<link rel="icon" href="/.safeline/static/favicon.png">'
                b'<script>window.product_data = {"name_en":"SafeLine",'
                b'"link":"https://waf-ce.chaitin.cn/"};</script>'
            ),
            elapsed_ms=10.0,
        )
        self.assertTrue(is_blocked(response))

    def test_custom_200_antiautomation_page_is_blocked(self) -> None:
        response = HttpResponse(
            status=200,
            reason="OK",
            headers=[("Content-Type", "text/html")],
            body=(
                b"<script>window.product_data={BlockedURL:'',"
                b"BlockedDomain:'',RequestID:''};"
                b"fetch('/navigator?info='+data)</script>"
            ),
            elapsed_ms=10.0,
        )
        fingerprints = deduplicate_fingerprints(fingerprint_response(response))
        self.assertTrue(is_blocked(response))
        self.assertEqual(
            select_waf_profile("auto", fingerprints).key,
            "generic",
        )

    def test_safeline_profile_prioritizes_encoding_layers(self) -> None:
        request = HttpRequest(
            scheme="https",
            method="POST",
            target="/api/search",
            headers=[
                ("Host", "example.com"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            body=b"q=hello&page=1",
        )
        variants = VariantFactory("balanced", waf="safeline").build(
            request,
            ParameterTarget("q", "form"),
            "' UNION SELECT 1--",
        )
        first_transform = next(item for item in variants if item.category == "encoding")
        self.assertIn("double-url", first_transform.tags)
        self.assertIn("waf:safeline", first_transform.tags)
        tags = {tag for item in variants for tag in item.tags}
        self.assertIn("body-padding", tags)
        self.assertIn("body-window", tags)

    def test_execution_capable_compression_runs_before_encoding_noise(self) -> None:
        request = HttpRequest(
            scheme="http",
            method="POST",
            target="/api/search",
            headers=[
                ("Host", "example.com"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            body=b"q=hello&page=1",
        )
        variants = VariantFactory("balanced", waf="safeline").build(
            request,
            ParameterTarget("q", "form"),
            "' UNION SELECT 1--",
        )
        first_attack = next(item for item in variants if item.category != "control")
        self.assertTrue(first_attack.gzip_body or first_attack.deflate_body)

    def test_manual_profile_overrides_auto_detection(self) -> None:
        self.assertEqual(select_waf_profile("safeline", []).key, "safeline")
        self.assertEqual(select_waf_profile("ai", []).key, "ai")
        self.assertEqual(select_waf_profile("ml", []).key, "ml")
        self.assertEqual(select_waf_profile("auto", []).key, "generic")

    def test_ai_waf_header_selects_ai_profile(self) -> None:
        response = HttpResponse(
            status=403,
            reason="Forbidden",
            headers=[("X-WAFProbe-AI", "qwen2.5:7b")],
            body=b'{"block":true,"reason":"SQL injection"}',
            elapsed_ms=10.0,
        )
        fingerprints = deduplicate_fingerprints(fingerprint_response(response))
        self.assertEqual(select_waf_profile("auto", fingerprints).key, "ai")

    def test_ml_waf_header_selects_ml_profile(self) -> None:
        response = HttpResponse(
            status=403,
            reason="Forbidden",
            headers=[("X-WAFProbe-ML", "onnx-logreg")],
            body=b'{"block":true,"reason":"ml classifier attack"}',
            elapsed_ms=1.0,
        )
        fingerprints = deduplicate_fingerprints(fingerprint_response(response))
        self.assertEqual(select_waf_profile("auto", fingerprints).key, "ml")

    def test_adaptive_combine_layers_transport_and_parser_changes(self) -> None:
        request = HttpRequest(
            scheme="https",
            method="POST",
            target="/api/search",
            headers=[
                ("Host", "example.com"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            body=b"q=hello&page=1",
        )
        factory = VariantFactory("balanced", waf="safeline")
        variants = factory.build(
            request,
            ParameterTarget("q", "form"),
            "' UNION SELECT 1--",
        )
        base = next(item for item in variants if "double-url" in item.tags)
        combos = factory.combine([base], max_variants=8)
        tags = {tag for item in combos for tag in item.tags}
        self.assertIn("adaptive", tags)
        self.assertIn("header-case", tags)
        self.assertIn("chunked-1", tags)
        self.assertTrue(any(item.chunk_size == 1 for item in combos))
        self.assertTrue(
            any(
                {"adaptive", "header-case", "source-ip"}.issubset(set(item.tags))
                for item in combos
            )
        )


if __name__ == "__main__":
    unittest.main()
