<p align="center">
  <img src="assets/hero.svg" alt="FuckWaf - WAF Differential Intelligence" width="100%">
</p>

<p align="center">
  <a href="README.md">中文</a> | English
</p>

<p align="center">
  <img alt="Version" src="https://img.shields.io/badge/version-0.23.0-f1c75b">
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-68a8ff">
  <img alt="Tests" src="https://img.shields.io/badge/tests-77-4ed6b8">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-f5f0e6">
  <img alt="Authorized only" src="https://img.shields.io/badge/use-authorized%20only-ff4d3d">
</p>

# FuckWaf

Authorized WAF differential testing, parser-visibility mapping, and evidence-driven payload evolution.

FuckWaf is a CLI security testing workbench for authorized engagements. It imports real HTTP requests from Burp, Yakit, a raw `.http` file, or a copied cURL command, then tests how the WAF and the origin application interpret the same request differently.

The project does not assume that a request bypassed a WAF just because it returned HTTP 200. It separates:

- WAF blocking
- Backend observation
- Reflection or storage
- Confirmed execution
- Authentication or authorization impact

## Highlights

- Raw HTTP and cURL import
- WAF fingerprinting with SafeLine, Aliyun, Tencent, Huawei, AI/ML WAF, and custom anti-automation signatures
- Baseline and positive-control testing
- Parser visibility mapping with benign markers
- Chunked, gzip/deflate, multipart, HPP, parameter encoding, method conversion, and HTTP/2 support
- SQL true/false differential testing
- XSS, command injection, traversal, SSRF, SSTI, XXE, GraphQL, and upload verification
- Adaptive payload mutation with bounded beam search
- Repeatable campaign execution with checkpoint/resume
- Evidence manifests with SHA256 hashes
- Red-team findings and blue-team remediation guidance in one report
- Interactive beginner wizard
- Local web workbench with real-time requests, responses, verdicts, and reports
- HTTP, HTTPS, and SOCKS5 proxy pools with rotation and connectivity checks
- Automatic attack planning from endpoint and parameter semantics
- Dedicated oracles for traversal, SQLi, browser XSS, SSRF, command injection, and SSTI

## Architecture

<p align="center">
  <img src="assets/architecture.svg" alt="FuckWaf architecture: request semantics, parser visibility, adaptive evolution, evidence, and intelligence" width="100%">
</p>

## Safety

Use FuckWaf only on systems you own or are explicitly authorized to test.

All network commands require `--authorized`. Host scope is restricted through the request Host and optional `--allow-host` entries.

The project does not include captured production requests, cookies, CSRF tokens, API keys, or runtime evidence.

## Installation

Requirements:

- Python 3.10+
- `httpx[http2]`

```bash
git clone https://github.com/ffdba/FuckWaf.git
cd FuckWaf
python -m pip install -e .
fuckwaf --version
```

You can also run it without installation:

```bash
python -m fuckwaf --help
```

The internal Python package name remains `wafprobe` for backward compatibility. Both `fuckwaf` and `wafprobe` console entry points are installed.

## Web Workbench

<p align="center">
  <img src="assets/dashboard.png" alt="FuckWaf web workbench with request input, live events, HTTP response, and reports" width="100%">
</p>

Start the local workbench:

```bash
fuckwaf dashboard
```

Open the `READY` URL printed in the terminal. The page accepts a URL, raw HTTP request, or cURL command, runs fingerprinting, scanning, or direct sending in a background job, and streams progress through Server-Sent Events.

The response tab now keeps every request/response exchange and expands the full request and response packets together. The result tab adds a Chinese interpretation with evidence, meaning, and next steps.

<p align="center">
  <img src="assets/dashboard-exchange.png" alt="FuckWaf exchange view with expandable request and response packets" width="100%">
</p>

The workbench binds only to `127.0.0.1`, uses a random free port by default, and requires a generated local API token.

## Proxy Pools

Import one proxy per line in the web workbench or a text file:

```text
http://127.0.0.1:8080
http://user:password@proxy.example:8080
https://proxy.example:8443
socks5://127.0.0.1:1080
socks5://user:password@127.0.0.1:1080
```

CLI commands accept `--proxy`, `--proxy-file`, and `--proxy-mode` for `scan`, `send`, and `fingerprint`.

## Interactive Wizard

The fastest way to start:

```bash
fuckwaf wizard
```

or:

```bash
python fuckwaf_wizard.py
```

The wizard asks for:

1. Authorization confirmation
2. Request source
3. Action
4. Parameter
5. Payload
6. WAF strategy
7. Execution confirmation

## Local Demo

The repository includes an isolated local demo:

- Backend: `http://127.0.0.1:19080`
- ML WAF: `http://127.0.0.1:19082`

See [demo/README.md](demo/README.md).

## Import a Request

### Raw HTTP

```bash
fuckwaf inspect \
  --request ./request.http \
  --scheme https \
  --output ./runs/inspect
```

### cURL

Save a browser, Burp, or Yakit "Copy as cURL" command as `request.curl`:

```bash
fuckwaf fingerprint \
  --curl-file ./request.curl \
  --authorized
```

Common cURL options are supported, including `-X`, `-H`, `-d`, `--data-raw`, `--data-binary`, `--json`, `-F`, cookies, and Basic Auth.

## Core Workflow

<p align="center">
  <img src="assets/workflow.svg" alt="FuckWaf workflow from request import to intelligence reporting" width="100%">
</p>

### 1. Inspect request semantics

```bash
fuckwaf inspect \
  --curl-file ./request.curl \
  --output ./runs/inspect
```

This identifies query, form, JSON, multipart, cookie, CSRF, authentication, duplicate parameters, and protocol features.

### 2. Fingerprint the WAF

```bash
fuckwaf fingerprint \
  --curl-file ./request.curl \
  --authorized
```

### 3. Map WAF/backend parser visibility

```bash
fuckwaf visibility \
  --curl-file ./request.curl \
  --param id \
  --location form \
  --waf auto \
  --output ./runs/visibility \
  --authorized
```

`PARSER_DIVERGENCE` means the WAF did not block and the origin application observed the benign marker.

### 4. Evolve a blocked payload

<p align="center">
  <img src="assets/cli-demo.svg" alt="Illustrative FuckWaf adaptive evolution CLI output" width="100%">
</p>

```bash
fuckwaf evolve \
  --curl-file ./request.curl \
  --param user_name \
  --payload-type sqli \
  --seed-payload "WAFLAB_EVOLVE' OR 1=1#" \
  --marker WAFLAB_EVOLVE \
  --visibility-report ./runs/visibility/visibility-report.json \
  --max-attempts 16 \
  --beam-width 4 \
  --strategy-limit 1 \
  --waf auto \
  --output ./runs/evolve \
  --authorized
```

The mutation engine supports SQLi, XSS, command injection, path traversal, SSTI, and generic payload families.

### 5. Build an intelligence report

```bash
fuckwaf intelligence \
  --visibility ./runs/visibility/visibility-report.json \
  --evolution ./runs/evolve/evolution-report.json \
  --send ./runs/send/send-report.json \
  --output ./runs/intelligence
```

The report classifies findings such as:

- `TOKEN_NORMALIZATION_GAP`
- `PARSER_VISIBILITY_MISMATCH`
- `COMPRESSION_DECODE_MISMATCH`
- `REFLECTION_NOT_EXECUTION`

It also emits defensive recommendations.

## Commands

| Command | Purpose |
|---|---|
| `wizard` | Interactive workflow |
| `dashboard` | Local web workbench |
| `inspect` | Offline request semantic analysis |
| `fingerprint` | WAF and environment fingerprinting |
| `scan` | Strategy and mutation scanning |
| `compare` | SQL true/false differential testing |
| `verify` | Vulnerability-specific marker verification |
| `send` | Send a real payload through a selected strategy |
| `visibility` | Map parser visibility with benign markers |
| `evolve` | Feedback-driven payload mutation |
| `campaign` | Multi-job repeatable testing |
| `preflight` | Offline campaign validation and request estimate |
| `intelligence` | Fuse evidence into root causes and remediation guidance |
| `window-scan` | Estimate body/context inspection boundaries |
| `calibrate` | Model/rule drift detection |
| `origin-scan` | Test explicitly supplied origin candidates |

## Result Model

| Field or verdict | Meaning |
|---|---|
| `BLOCKED` | WAF blocked the request |
| `waf_bypassed` | WAF did not block; backend execution is not implied |
| `backend_observed` | A marker appeared in body, header, or cookie |
| `verified` | Marker appeared in a 2xx response body or a vulnerability oracle passed |
| `PARSER_DIVERGENCE` | WAF passed the request and the backend observed the marker |
| `VERIFIED_STABLE` | Campaign reached the required success count |

## Project Structure

```text
wafprobe/
  cli.py
  dashboard.py
  proxy.py
  engine.py
  semantics.py
  mutators.py
  rawhttp.py
  visibility.py
  evolve.py
  intelligence.py
  send.py
  campaign.py
  fingerprint.py
  webui/
tests/
docs/
examples/
assets/
```

## Documentation

- [Chinese README](README.md)
- [Quick start](docs/START_HERE.md)
- [Full user guide](docs/USER_GUIDE.md)
- [Chinese web walkthrough](docs/WEB_DEMO.md)

## Testing

```bash
python -m unittest discover -s tests -v
```

The repository includes a GitHub Actions workflow for running the test suite.

## License

MIT

