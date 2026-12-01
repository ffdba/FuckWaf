from __future__ import annotations

import unittest

from wafprobe.model import HttpRequest
from wafprobe.mutators import VariantFactory
from wafprobe.parameters import ParameterTarget


class MutatorTests(unittest.TestCase):
    def test_balanced_profile_has_expected_categories(self) -> None:
        request = HttpRequest(
            scheme="https",
            method="GET",
            target="/search?q=hello",
            headers=[("Host", "example.com")],
        )
        variants = VariantFactory("balanced").build(
            request,
            ParameterTarget("q", "query"),
            "<script>alert(1)</script>",
        )
        categories = {item.category for item in variants}
        self.assertIn("control", categories)
        self.assertIn("encoding", categories)
        self.assertIn("semantic", categories)
        self.assertIn("hpp", categories)
        self.assertIn("source-ip", categories)
        self.assertGreater(len(variants), 10)

    def test_deep_profile_contains_path_and_padding(self) -> None:
        request = HttpRequest(
            scheme="https",
            method="POST",
            target="/api",
            headers=[
                ("Host", "example.com"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            body=b"q=hello",
        )
        variants = VariantFactory("deep").build(
            request,
            ParameterTarget("q", "form"),
            "' UNION SELECT 1--",
        )
        tags = {tag for item in variants for tag in item.tags}
        self.assertIn("padding", tags)
        self.assertIn("path", tags)

    def test_preencoded_payloads_are_not_double_escaped(self) -> None:
        request = HttpRequest(
            scheme="https",
            method="GET",
            target="/file?q=sample.txt",
            headers=[("Host", "example.com")],
        )
        variants = VariantFactory("deep").build(
            request,
            ParameterTarget("q", "query"),
            "<script>.txt</script>",
        )
        unicode_variant = next(item for item in variants if "unicode-percent" in item.tags)
        overlong_variant = next(item for item in variants if "overlong-utf8" in item.tags)
        self.assertIn("%u003c", unicode_variant.request.target)
        self.assertNotIn("%25u003c", unicode_variant.request.target)
        self.assertIn("%c0%ae", overlong_variant.request.target)
        self.assertNotIn("%25c0%25ae", overlong_variant.request.target)

    def test_get_query_can_move_to_compressed_post_body(self) -> None:
        request = HttpRequest(
            scheme="https",
            method="GET",
            target="/search?q=hello",
            headers=[("Host", "example.com")],
        )
        variants = VariantFactory("balanced", waf="safeline").build(
            request,
            ParameterTarget("q", "query"),
            "' UNION SELECT 1--",
        )
        moved = next(
            item
            for item in variants
            if "query-to-form" in item.tags and item.gzip_body
        )
        self.assertEqual(moved.request.method, "POST")
        self.assertTrue(moved.request.body)
        self.assertNotIn("q=", moved.request.target)

    def test_ai_profile_builds_context_window_variants(self) -> None:
        request = HttpRequest(
            scheme="https",
            method="GET",
            target="/search?q=hello",
            headers=[("Host", "example.com")],
        )
        variants = VariantFactory("quick", waf="ai").build(
            request,
            ParameterTarget("q", "query"),
            "1 AND 1=1",
        )
        context_variants = [
            item for item in variants if "ai-context-window" in item.tags
        ]
        self.assertEqual(len(context_variants), 2)
        self.assertTrue(
            all(item.request.method == "POST" for item in context_variants)
        )
        self.assertTrue(
            all(len(item.request.body) > 8192 for item in context_variants)
        )

    def test_ml_profile_uses_four_kilobyte_window_variants(self) -> None:
        request = HttpRequest(
            scheme="http",
            method="GET",
            target="/search?q=hello",
            headers=[("Host", "example.com")],
        )
        variants = VariantFactory("quick", waf="ml").build(
            request,
            ParameterTarget("q", "query"),
            "1 AND 1=1",
        )
        context_variants = [
            item for item in variants if "ml-context-window" in item.tags
        ]
        self.assertEqual(len(context_variants), 5)
        tags = {tag for item in context_variants for tag in item.tags}
        self.assertIn("1kb", tags)
        self.assertIn("4kb", tags)
        self.assertIn("16kb", tags)

    def test_no_padding_mode_removes_window_and_size_variants(self) -> None:
        request = HttpRequest(
            scheme="http",
            method="POST",
            target="/product",
            headers=[
                ("Host", "example.com"),
                ("Content-Type", "application/x-www-form-urlencoded"),
            ],
            body=b"id=1",
        )
        variants = VariantFactory(
            "deep",
            waf="ml",
            include_padding=False,
        ).build(
            request,
            ParameterTarget("id", "form"),
            "1 AND 1=1",
        )
        self.assertFalse(
            any(
                item.category == "size"
                or "padding" in item.tags
                or "ml-context-window" in item.tags
                for item in variants
            )
        )
        self.assertTrue(any("chunked" in item.tags for item in variants))


if __name__ == "__main__":
    unittest.main()

