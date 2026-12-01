# Start Here

## Interactive Wizard

```bash
python -m fuckwaf wizard
```

or:

```bash
python fuckwaf_wizard.py
```

The wizard asks for:

1. Authorization confirmation
2. Raw `.http`, cURL, URL, or a local demo
3. Action
4. Parameter
5. Payload
6. WAF strategy
7. Execution confirmation
8. Report location

## Prepare an Authorized Request

Capture a request from Burp, Yakit, or browser developer tools.

Recommended formats:

- Raw HTTP request saved as `request.http`
- Copy as cURL saved as `request.curl`

## Inspect the Request

```bash
python -m fuckwaf inspect \
  --curl-file ./request.curl \
  --output ./runs/inspect
```

This identifies parameters, CSRF fields, authentication fields, body type, and protocol features without sending network traffic.

## Fingerprint the WAF

```bash
python -m fuckwaf fingerprint \
  --curl-file ./request.curl \
  --authorized
```

## Map Parser Visibility

```bash
python -m fuckwaf visibility \
  --curl-file ./request.curl \
  --param id \
  --location form \
  --waf auto \
  --output ./runs/visibility \
  --authorized
```

Look for:

```text
PARSER_DIVERGENCE
```

This means the WAF did not block the request and the backend observed the benign marker.

## Evolve a Blocked Payload

```bash
python -m fuckwaf evolve \
  --curl-file ./request.curl \
  --param user_name \
  --payload-type sqli \
  --seed-payload "WAFLAB_EVOLVE' OR 1=1#" \
  --marker WAFLAB_EVOLVE \
  --visibility-report ./runs/visibility/visibility-report.json \
  --max-attempts 16 \
  --beam-width 4 \
  --strategy-limit 1 \
  --output ./runs/evolve \
  --authorized
```

## Build an Intelligence Report

```bash
python -m fuckwaf intelligence \
  --visibility ./runs/visibility/visibility-report.json \
  --evolution ./runs/evolve/evolution-report.json \
  --send ./runs/send/send-report.json \
  --output ./runs/intelligence
```

## Full Guide

See [USER_GUIDE.md](USER_GUIDE.md).

