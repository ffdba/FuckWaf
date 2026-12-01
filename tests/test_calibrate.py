from __future__ import annotations

import unittest

from wafprobe.calibrate import _snapshot
from wafprobe.model import HttpResponse


class CalibrationTests(unittest.TestCase):
    def test_snapshot_keeps_model_headers_and_decision(self) -> None:
        response = HttpResponse(
            status=403,
            reason="Forbidden",
            headers=[
                ("Server", "mlwaf"),
                ("X-WAFProbe-ML", "onnx-logreg"),
                ("X-WAFProbe-ML-Score", "0.712"),
            ],
            body=b'{"block":true}',
            elapsed_ms=1.2,
        )
        snapshot = _snapshot("true", response)
        self.assertTrue(snapshot.blocked)
        self.assertEqual(snapshot.status, 403)
        self.assertEqual(snapshot.model_headers["X-WAFProbe-ML"], "onnx-logreg")
        self.assertEqual(len(snapshot.body_sha256), 64)


if __name__ == "__main__":
    unittest.main()
