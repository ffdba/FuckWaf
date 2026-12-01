# Local Demo

This directory contains a local, isolated demo environment:

- `app.py`: intentionally vulnerable HTTP application on `127.0.0.1:19080`
- `ml_waf_proxy.py`: light ML/ONNX WAF on `127.0.0.1:19082`

It is included only for local testing and documentation. Do not expose it to a network.

## Install Demo Dependencies

```bash
python -m pip install numpy onnxruntime requests
```

## Start

Terminal 1:

```bash
cd demo
python app.py
```

Terminal 2:

```bash
cd demo
python ml_waf_proxy.py
```

## Endpoints

```text
http://127.0.0.1:19080/health
http://127.0.0.1:19080/product?id=1
http://127.0.0.1:19082/product?id=1
http://127.0.0.1:19082/search?q=hello
```

The port `19082` service rejects some attack samples and forwards accepted requests to the application on `19080`.

## Wizard

Start FuckWaf and choose the local demo source:

```bash
python -m fuckwaf wizard
```

## Training

Optional:

```bash
cd demo
python mlwaf_train.py
```

This retrains the small ONNX classifier and updates `mlwaf.onnx` and `mlwaf-metrics.json`.

