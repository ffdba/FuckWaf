from __future__ import annotations

import unittest

from wafprobe.vulnplugins import build_plugin


class VulnPluginTests(unittest.TestCase):
    def test_xss_oracle_requires_executable_tag(self) -> None:
        plugin = build_plugin("xss", "UNIT")
        self.assertTrue(
            plugin.success("<svg onload=alert('WAFLAB_XSS_UNIT')>", "")
        )
        self.assertFalse(
            plugin.success("＜svg onload=alert('WAFLAB_XSS_UNIT')＞", "")
        )

    def test_marker_oracles(self) -> None:
        self.assertTrue(
            build_plugin("cmd", "UNIT").success("WAFLAB_CMD_UNIT", "")
        )
        self.assertTrue(
            build_plugin("traversal", "UNIT").success("WAFLAB_TRAVERSAL_OK", "")
        )
        self.assertTrue(
            build_plugin("traversal", "UNIT").success(
                "; for 16-bit app support\n[fonts]\n",
                "",
            )
        )
        self.assertTrue(
            build_plugin("ssrf", "UNIT").success("WAFLAB_OK", "")
        )
        self.assertTrue(
            build_plugin("ssti", "UNIT").success("WAFLAB_SSTI_OK", "")
        )
        self.assertTrue(
            build_plugin("xxe", "UNIT").success("WAFLAB_XXE_OK", "")
        )
        self.assertTrue(
            build_plugin("graphql", "UNIT").success("WAFLAB_GRAPHQL_OK", "")
        )
        self.assertTrue(
            build_plugin("upload", "UNIT").success("WAFLAB_UPLOAD_OK", "")
        )

    def test_upload_probe_starts_with_executable_marker(self) -> None:
        plugin = build_plugin("upload", "UNIT")
        self.assertEqual(plugin.payloads[0].label, "php-marker")
        self.assertIn("<?php", plugin.payloads[0].value)


if __name__ == "__main__":
    unittest.main()
