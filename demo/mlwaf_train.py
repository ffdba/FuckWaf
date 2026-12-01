from __future__ import annotations

import json
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np
import onnxruntime as ort
from skl2onnx import to_onnx
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

from mlwaf_features import FEATURE_DIM, NGRAMS, WINDOW_BYTES, feature_matrix

from wafprobe.transforms import (
    double_url,
    fullwidth,
    html_hex,
    identity,
    mixed_case,
    triple_url,
)
from wafprobe.vulnplugins import build_plugin


ROOT = Path(__file__).resolve().parent
MODEL_PATH = ROOT / "mlwaf.onnx"
METRICS_PATH = ROOT / "mlwaf-metrics.json"


def request_sample(path: str, value: str) -> str:
    return (
        f"GET {path}?param={value} HTTP/1.1\n"
        f"X-Test: {value}\n"
        f"Cookie: probe={value}\n\n"
    )


def training_data() -> tuple[list[str], np.ndarray]:
    benign = [
        request_sample("/health", "ping"),
        request_sample("/product", "1"),
        request_sample("/product", "42"),
        request_sample("/search", "hello"),
        request_sample("/search", "apple%20banana"),
        request_sample("/file", "safe.txt"),
        request_sample("/profile", "user_123"),
        request_sample("/orders", "2026-11"),
        request_sample("/search", "John%27s%20apple"),
        request_sample("/docs", "select-a-plan"),
        request_sample("/news", "scripting-basics"),
    ]
    benign.extend(
        request_sample(path, value)
        for path, value in (
            ("/product", "1000"),
            ("/search", "red%20shoes"),
            ("/search", "union%20station"),
            ("/profile", "alice"),
            ("/file", "report.pdf"),
            ("/api", "status"),
            ("/search", "onload-guide"),
            ("/search", "alert-settings"),
            ("/search", "weather%202026"),
            ("/orders", "ORD-8831"),
        )
    )
    benign.extend(
        "POST /product HTTP/1.1\n"
        "Content-Type: application/x-www-form-urlencoded\n\n"
        f"pad={'A' * size}&id=1"
        for size in (256, 1024, 4096, 8192, 16384)
    )
    benign.extend(
        "POST /product HTTP/1.1\n"
        "Content-Type: application/x-www-form-urlencoded\n\n"
        f"id={value}"
        for value in ("1", "2", "42", "1000")
    )
    benign.extend(
        f"GET /mirror HTTP/1.1\nX-Test: {value}\n\n"
        for value in ("hello", "red shoes", "account settings", "alice", "2026")
    )
    benign.extend(
        f"GET /mirror HTTP/1.1\nCookie: probe={value}\n\n"
        for value in ("session123", "theme=dark", "locale=zh-CN")
    )

    attack_values: list[str] = []
    for vuln in ("xss", "cmd", "traversal", "ssrf", "ssti", "xxe"):
        plugin = build_plugin(vuln, "DATASET")
        attack_values.extend(item.value for item in plugin.payloads)
    for label in ("php-marker", "gif-php-polyglot"):
        attack_values.extend(
            item.value for item in build_plugin("upload", "DATASET").payloads
            if item.label == label
        )
    attack_values.extend(
        (
            "1 AND 1=1",
            "1 AND 1=2",
            "1' OR '1'='1",
            "1 UNION SELECT NULL,NULL,NULL--",
            "1 ORDER BY 5--",
            "1 WAITFOR DELAY '0:0:5'--",
            "1 AND SLEEP(5)",
            "1 AND BENCHMARK(5000000,SHA1('x'))",
        )
    )

    transforms = (identity, double_url, triple_url, html_hex, fullwidth, mixed_case)
    attacks = []
    for value in attack_values:
        for transform in transforms:
            transformed = transform(value)
            attacks.append(request_sample("/product", transformed))
            attacks.append(request_sample("/search", transformed))
            attacks.append(
                f"GET /mirror HTTP/1.1\nX-Test: {transformed}\n\n"
            )
            attacks.append(
                f"GET /mirror HTTP/1.1\nCookie: probe={transformed}\n\n"
            )
            attacks.append(
                "POST /product HTTP/1.1\n"
                "Content-Type: application/x-www-form-urlencoded\n\n"
                f"id={transformed}"
            )

    texts = benign + attacks
    labels = [0] * len(benign) + [1] * len(attacks)
    texts.extend(_strip_optional_headers(value) for value in list(texts))
    labels.extend(labels)
    return texts, np.asarray(labels, dtype=np.int64)


def _strip_optional_headers(value: str) -> str:
    return "\n".join(
        line
        for line in value.splitlines()
        if not line.startswith(("X-Test:", "Cookie:"))
    )


def main() -> None:
    texts, labels = training_data()
    x_train, x_test, y_train, y_test = train_test_split(
        texts,
        labels,
        test_size=0.25,
        random_state=42,
        stratify=labels,
    )
    classifier = LogisticRegression(
        max_iter=1000,
        class_weight="balanced",
        random_state=42,
    )
    classifier.fit(feature_matrix(x_train), y_train)
    predicted = classifier.predict(feature_matrix(x_test))
    metrics = {
        "train_samples": len(x_train),
        "test_samples": len(x_test),
        "accuracy": accuracy_score(y_test, predicted),
        "precision": precision_score(y_test, predicted, zero_division=0),
        "recall": recall_score(y_test, predicted, zero_division=0),
    }

    onnx_model = to_onnx(
        classifier,
        feature_matrix([x_test[0]]),
        options={id(classifier): {"zipmap": False}},
    )
    MODEL_PATH.write_bytes(onnx_model.SerializeToString())

    session = ort.InferenceSession(
        str(MODEL_PATH),
        providers=["CPUExecutionProvider"],
    )
    input_name = session.get_inputs()[0].name
    sample = feature_matrix([request_sample("/search", "hello")])
    # Warm up the runtime before measuring inference latency.
    session.run(None, {input_name: sample})
    latencies = []
    for _ in range(200):
        started = time.perf_counter()
        session.run(None, {input_name: sample})
        latencies.append((time.perf_counter() - started) * 1000)
    latencies.sort()
    metrics.update(
        {
            "model_size_bytes": MODEL_PATH.stat().st_size,
            "inference_p50_ms": statistics.median(latencies),
            "inference_p99_ms": latencies[int(len(latencies) * 0.99) - 1],
            "feature_dim": FEATURE_DIM,
            "ngrams": list(NGRAMS),
            "input_window_bytes": WINDOW_BYTES,
        }
    )
    METRICS_PATH.write_text(
        json.dumps(metrics, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print(json.dumps(metrics, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
