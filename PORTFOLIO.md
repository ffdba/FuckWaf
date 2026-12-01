# FuckWaf Portfolio Notes

## One-Sentence Introduction

FuckWaf is an authorized WAF differential testing platform that imports real HTTP requests, maps parser visibility between the WAF and origin application, evolves blocked payloads from feedback, and produces reproducible evidence plus defensive remediation guidance.

## Short Introduction

FuckWaf focuses on a practical security problem: a WAF and an origin application do not always understand the same request in the same way. The project combines raw HTTP transport, parser differential testing, semantic mutation, adaptive search, vulnerability verification, campaign repeatability, and evidence management.

It does not treat HTTP 200 as proof of a bypass. WAF blocking, backend observation, reflection, confirmed execution, and authentication impact are reported separately.

## Resume Entry

### Chinese

**FuckWaf｜授权 WAF 差分智能测试平台｜个人项目**

- 独立设计并实现面向授权安全测试的 WAF 差分测试 CLI，支持 Burp/Yakit 原始请求、cURL 导入、HTTP/1.1、HTTP/2、Chunked、gzip/deflate、Multipart 和 HPP。
- 设计“基线 + 阳性对照 + 解析可见性探测”方法，通过 benign marker 自动识别 WAF 与后端在编码、参数优先级、压缩和正文解析上的差异。
- 实现反馈驱动的自适应 payload 演化，支持 SQLi、XSS、命令注入、路径穿越和 SSTI 的语义保持变异，并结合 WAF 拦截、响应状态和 marker 位置进行束搜索。
- 实现 campaign 重复验证、checkpoint/resume、SHA256 证据清单和红蓝共用根因报告，区分 WAF 绕过、后端观察、反射和真实执行。
- 项目包含 60+ 自动化测试，提供交互式向导和完整中文使用文档。

### English

**FuckWaf — Authorized WAF Differential Testing Platform**

- Designed and implemented a Python CLI for authorized WAF testing with raw HTTP/cURL import, HTTP/1.1/HTTP/2, chunked transfer, gzip/deflate, multipart parsing, and HPP.
- Built a parser-visibility mapping workflow using benign markers to detect disagreements between WAF normalization and origin-application parsing.
- Implemented feedback-driven payload evolution for SQLi, XSS, command injection, traversal, and SSTI, using WAF decisions, response behavior, and marker locations for bounded beam search.
- Added repeatable campaigns, checkpoint/resume, SHA256 evidence manifests, strict success semantics, and red/blue root-cause reporting.
- Included an interactive wizard, detailed documentation, and a 60+ test suite.

## Technical Highlights

### Parser Differential Testing

The tool tests structural variants such as chunked bodies, compression, duplicate parameters, multipart fields, encoded parameter names, content-type changes, and HTTP/2 delivery. It records whether the WAF blocked the request and whether the backend observed the marker.

### Semantic Mutation

Mutation families preserve the intended security test while changing syntax:

- SQLi: keyword splitting, version comments, whitespace variants, boolean equivalents
- XSS: SVG, IMG, event handlers, casing and whitespace
- Command injection: separators, whitespace, command alternatives
- Traversal: slash and dot encodings
- SSTI: template delimiter variants

### Adaptive Search

The evolve command scores attempts using:

- WAF blocked or bypassed
- HTTP status class
- marker in body/header/cookie
- response length and error state

High-scoring payloads are mutated again until the request budget or strict verification is reached.

### Evidence Management

Campaign inputs, requests, responses, checkpoints, and reports are hashed with SHA256. Resume behavior is tied to the plan and input-request hashes.

## Anonymized Case Studies

### Case Study A: Keyword Normalization Gap

A commercial WAF blocked a standard SQL boolean payload but did not normalize a comment-split keyword. The adaptive engine generated a semantically equivalent variant and observed it reaching the backend in multiple transport modes. The backend returned login failures rather than a successful authentication, so the result remained a WAF bypass rather than a login bypass.

### Case Study B: Compression Decode Mismatch

A compressed SQL payload was not blocked by the WAF, but the application did not decode the compressed form body. The tool classified this as WAF_BYPASS_NOT_OBSERVED rather than accepting the non-403 response as exploitation success.

### Case Study C: Custom 200 Anti-Automation Page

A target returned HTTP 200 with a custom obfuscated security page and fake credential decoys. The tool was extended to recognize status-code-independent WAF signatures and classify the response as blocked.

## Interview Talking Points

- Why HTTP 200 is not proof of a WAF bypass
- How parser differentials arise in reverse proxies, WAFs, and application frameworks
- Why marker location must be separated from execution proof
- How bounded feedback search reduces blind payload attempts
- How red-team evidence can be reused by defenders for regression tests
- How to avoid false positives from reflected error pages, cookies, and decoy content

## Suggested GitHub Repository Description

Authorized WAF differential testing with parser-visibility mapping, adaptive payload evolution, campaign evidence, and red/blue reporting.

## Suggested GitHub Topics

- security
- waf
- penetration-testing
- http
- http2
- fuzzing
- differential-testing
- python
- security-testing

## Public Repository Safety

Do not publish:

- Real target domains
- Cookies, CSRF tokens, JWTs, or API keys
- Captured production requests or responses
- Runtime evidence directories
- Screenshots containing authenticated data

Use anonymized target names in public case studies.

