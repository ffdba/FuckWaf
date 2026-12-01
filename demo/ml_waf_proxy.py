from __future__ import annotations

import gzip
import json
import sys
import time
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote_plus

import numpy as np
import onnxruntime as ort
import requests

from mlwaf_features import WINDOW_BYTES, extract_features


LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 19082
UPSTREAM = "http://127.0.0.1:19080"
MODEL_PATH = Path(__file__).resolve().parent / "mlwaf.onnx"
THRESHOLD = 0.55

SESSION = ort.InferenceSession(
    str(MODEL_PATH),
    providers=["CPUExecutionProvider"],
)
INPUT_NAME = SESSION.get_inputs()[0].name


class MlWafHandler(BaseHTTPRequestHandler):
    server_version = "WAFProbeMLWAF/1.0"

    def do_GET(self) -> None:  # noqa: N802
        self._handle()

    def do_POST(self) -> None:  # noqa: N802
        self._handle()

    def _handle(self) -> None:
        body, chunk_count = self._read_body()
        decoded_body = body
        content_encoding = (self.headers.get("Content-Encoding") or "").lower()
        try:
            if content_encoding == "gzip":
                decoded_body = gzip.decompress(body)
            elif content_encoding == "deflate":
                decoded_body = zlib.decompress(body)
        except (OSError, EOFError, zlib.error):
            self._json_reply(
                400,
                {"block": False, "reason": "invalid encoding"},
                0.0,
                chunk_count,
            )
            return

        relevant_headers = []
        for key, value in self.headers.items():
            if key.lower() in {
                "cookie",
                "x-test",
                "referer",
                "content-type",
            }:
                relevant_headers.append(f"{key}: {value}")
        sample = (
            f"{self.command} {self.path} HTTP/1.1\n"
            + "\n".join(relevant_headers)
            + "\n\n"
            + decoded_body.decode("utf-8", errors="replace")
        )
        sample = _normalize(sample)
        sample = sample.encode("utf-8", errors="ignore")[:WINDOW_BYTES].decode(
            "utf-8", errors="ignore"
        )
        started = time.perf_counter()
        features = extract_features(sample).reshape(1, -1)
        outputs = SESSION.run(None, {INPUT_NAME: features})
        probabilities = np.asarray(outputs[1]).reshape(-1)
        attack_probability = float(probabilities[1])
        inference_ms = (time.perf_counter() - started) * 1000

        if attack_probability >= THRESHOLD:
            self._json_reply(
                403,
                {
                    "block": True,
                    "reason": "ml classifier attack",
                    "probability": round(attack_probability, 6),
                },
                inference_ms,
                chunk_count,
            )
            return

        headers = {
            key: value
            for key, value in self.headers.items()
            if key.lower() not in {"host", "connection", "content-length"}
        }
        try:
            upstream = requests.request(
                self.command,
                UPSTREAM + self.path,
                headers=headers,
                data=body,
                timeout=10,
                allow_redirects=False,
            )
        except requests.RequestException as exc:
            self._json_reply(
                502,
                {"block": False, "reason": str(exc)},
                inference_ms,
                chunk_count,
            )
            return

        self.send_response(upstream.status_code)
        for key, value in upstream.headers.items():
            if key.lower() in {"connection", "transfer-encoding", "content-length"}:
                continue
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(upstream.content)))
        self.send_header("X-WAFProbe-ML", "onnx-logreg")
        self.send_header("X-WAFProbe-Inference-Ms", f"{inference_ms:.3f}")
        self.send_header("X-WAFProbe-ML-Score", f"{attack_probability:.6f}")
        self.send_header("X-WAFProbe-Chunks", str(chunk_count))
        self.end_headers()
        self.wfile.write(upstream.content)

    def _json_reply(
        self,
        status: int,
        payload: dict,
        inference_ms: float,
        chunk_count: int,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-WAFProbe-ML", "onnx-logreg")
        self.send_header("X-WAFProbe-Inference-Ms", f"{inference_ms:.3f}")
        self.send_header("X-WAFProbe-ML-Score", f"{payload.get('probability', 1.0):.6f}")
        self.send_header("X-WAFProbe-Chunks", str(chunk_count))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> tuple[bytes, int]:
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            output = bytearray()
            chunk_count = 0
            while True:
                line = self.rfile.readline().strip()
                size = int(line.split(b";", 1)[0], 16)
                if size == 0:
                    while True:
                        trailer = self.rfile.readline()
                        if trailer in (b"", b"\r\n", b"\n"):
                            break
                    break
                output.extend(self.rfile.read(size))
                self.rfile.read(2)
                chunk_count += 1
            return bytes(output), chunk_count
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length), 0

    def log_message(self, fmt: str, *args) -> None:
        sys.stdout.write(f"{self.address_string()} {fmt % args}\n")
        sys.stdout.flush()


def _normalize(value: str) -> str:
    for _ in range(3):
        decoded = unquote_plus(value)
        if decoded == value:
            break
        value = decoded
    return value


if __name__ == "__main__":
    server = ThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), MlWafHandler)
    print(f"READY host={LISTEN_HOST} port={LISTEN_PORT} model={MODEL_PATH.name}", flush=True)
    server.serve_forever()
