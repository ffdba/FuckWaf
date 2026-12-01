<p align="center">
  <img src="assets/hero.zh.svg" alt="FuckWaf - WAF 差分智能测试平台" width="100%">
</p>

<p align="center">
  <a href="README.md">中文</a> | <a href="README.en.md">English</a>
</p>

<p align="center">
  <img alt="版本" src="https://img.shields.io/badge/version-0.23.0-f1c75b">
  <img alt="Python" src="https://img.shields.io/badge/python-3.10%2B-68a8ff">
  <img alt="测试" src="https://img.shields.io/badge/tests-77-4ed6b8">
  <img alt="许可证" src="https://img.shields.io/badge/license-MIT-f5f0e6">
  <img alt="仅限授权测试" src="https://img.shields.io/badge/use-authorized%20only-ff4d3d">
</p>

# FuckWaf

FuckWaf 是一个面向**已授权安全测试**的 WAF 差分智能测试平台。

它直接导入 Burp、Yakit、原始 `.http` 文件或 Copy as cURL 请求，研究 WAF 与后端应用是否在用相同方式理解同一个 HTTP 请求。

项目不把 HTTP 200 当作绕过成功的证据，而是严格区分：

- WAF 是否拦截
- 后端是否观察到输入
- 输入只是被反射、写入 Cookie，还是真正执行
- 是否影响认证或权限

## 为什么不是 Payload 字典

传统工具主要依赖预设 Payload 和正则规避。FuckWaf 的核心是寻找：

```text
WAF 解析结果 ≠ 后端解析结果
```

重点测试以下解析差异：

- gzip、deflate、Chunked 正文解码
- Query、Form、JSON、Multipart、Cookie 和 Header 语义
- HPP 重复参数与同名 JSON/Multipart 字段
- 参数名编码、Content-Type 和协议结构变化
- HTTP/1.1 与 HTTP/2 处理差异
- SQL 关键字归一化、注释折叠和规则匹配缺口
- SafeLine 非标准拦截状态码与 HTTP 200 自定义反自动化页面

## 核心能力

- 原始 HTTP 与 cURL 请求导入
- SafeLine、阿里云、腾讯云、华为云、AI/ML WAF 和自定义反自动化页面指纹
- 正常基线、未变异阳性对照和黑盒响应差分
- 使用 benign marker 的 WAF/后端解析可见性探测
- SQL true/false 差分测试
- XSS、命令注入、路径穿越、SSRF、SSTI、XXE、GraphQL 和上传验证
- SQLi、XSS、CMD、Traversal、SSTI 分类语义变异
- 基于反馈的自适应 Payload 演化与束搜索
- 批量 campaign、重复验证、checkpoint 和断点恢复
- SHA256 证据清单、精确请求响应和红蓝共用根因报告
- 面向新手的交互式向导
- 本地 Web 可视化工作台，实时展示请求、响应、判定和报告
- HTTP、HTTPS、SOCKS5 代理池导入、轮换和连通性检查
- 自动攻击规划：按接口和参数语义选择 SQLi、XSS、命令注入、路径穿越、SSRF 和 SSTI
- 自动 Oracle：布尔/错误/延迟 SQLi、浏览器 XSS、文件 Marker、SSRF 回显、安全命令与 SSTI Marker

## 整体架构

<p align="center">
  <img src="assets/architecture.zh.svg" alt="FuckWaf 架构：请求语义、解析可见性、自适应演化、证据与情报" width="100%">
</p>

## 工作流程

<p align="center">
  <img src="assets/workflow.zh.svg" alt="FuckWaf 从请求导入到情报报告的完整流程" width="100%">
</p>

## 自适应演化演示

<p align="center">
  <img src="assets/cli-demo.zh.svg" alt="FuckWaf 自适应 Payload 演化 CLI 演示" width="100%">
</p>

## 结果判定模型

| 字段或结果 | 含义 |
|---|---|
| `BLOCKED` | 请求被 WAF 拦截 |
| `waf_bypassed` | WAF 未拦截，但不代表漏洞执行 |
| `backend_observed` | Marker 出现在 Body、Header 或 Cookie |
| `verified` | Marker 出现在 2xx 正文，或漏洞专用 Oracle 通过 |
| `PARSER_DIVERGENCE` | WAF 放行，同时后端观察到了同一 Marker |
| `VERIFIED_STABLE` | Campaign 达到要求成功轮次 |

## 安全边界

本项目只允许用于：

- 你自己拥有或明确授权的系统
- 已批准测试窗口和请求频率的内部项目
- 隔离靶场、研究环境和授权攻防演练

所有联网命令必须显式传入 `--authorized`。Host 范围由原始请求 Host 和 `--allow-host` 限制。

仓库不包含真实目标域名、Cookie、CSRF Token、Authorization、JWT、AK/Secret、运行日志或生产响应。

## 安装

运行要求：

- Python 3.10+
- `httpx[http2]`

```bash
git clone https://github.com/ffdba/FuckWaf.git
cd FuckWaf
python -m pip install -e .
fuckwaf --version
```

不安装也可以运行：

```bash
python -m fuckwaf --help
```

内部 Python 包名保留为 `wafprobe`，用于兼容旧代码；官方命令为 `fuckwaf`。

## Web 可视化工作台

<p align="center">
  <img src="assets/dashboard.zh.png" alt="FuckWaf Web 工作台：请求输入、实时事件、HTTP 响应和结果报告" width="100%">
</p>

启动本地工作台：

```bash
fuckwaf dashboard
```

终端会输出类似下面的地址：

```text
READY url=http://127.0.0.1:63124/?token=... port=63124
```

打开该地址后可以直接使用页面：

1. 选择 `URL`、`原始 HTTP` 或 `cURL` 输入方式。
2. 粘贴目标请求，点击放大镜解析参数。
3. 选择智能检测、指纹识别、变异扫描或直接发送。
4. 勾选“目标已获授权”并点击“启动”。
5. 在“实时事件”中查看每次请求，在“响应”中查看状态码、响应头和正文。
6. 任务完成后在“结果”中查看结构化 JSON 和报告文件路径。

“响应”页会保留全部请求/响应交换记录。点击任意记录即可同时展开请求包和响应包；结果页会直接给出中文结论、关键证据、如何解读和建议下一步。

<p align="center">
  <img src="assets/dashboard-exchange.zh.png" alt="FuckWaf 响应页：所有请求与响应交换记录可折叠展开" width="100%">
</p>

工作台默认只监听 `127.0.0.1`，自动使用系统分配的空闲端口，并生成一次性访问令牌。不要把带令牌的地址发送给其他人。

### 自动攻击规划

“智能检测”配合 Payload 类型“自动规划”时，工具会从 URL、参数名和请求结构推断攻击假设：

| 参数或接口特征 | 自动测试 |
|---|---|
| `file/path/name` 或 `/file` | 路径穿越、常见 Linux/Windows 文件 |
| `id/*_id` 或 `/product` | SQLi 布尔、报错和延迟差分 |
| `q/search/query` 或 `/search` | 浏览器 XSS，再测试 SQLi |
| `url/callback/redirect` 或 `/fetch` | SSRF 内部回显 |
| `cmd/command/exec` 或 `/cmd` | 安全命令 Marker |
| `tpl/template` 或 `/render` | SSTI 算术 Oracle |

每个假设先发送控制请求：

1. 控制请求被 WAF 拦截时，自动进入位置、编码、压缩、分块和参数聚合搜索。
2. 控制请求未被拦截时，直接执行该漏洞族专用 Oracle。
3. 后端没有可观察结果时，继续下一个 Payload 或攻击族。
4. 命中 Oracle 后停止，保存请求、响应、策略和报告。

### 代理池

进入左侧“代理池”，粘贴或导入代理列表：

```text
http://127.0.0.1:8080
http://user:password@proxy.example:8080
https://proxy.example:8443
socks5://127.0.0.1:1080
socks5://user:password@127.0.0.1:1080
```

支持逐行导入 `.txt`，也支持页面内直接编辑。点击“连通性检查”只验证代理端口是否可连接；点击“应用到测试”后，所有新任务按轮询或随机方式选择代理。

命令行同样支持代理池：

```bash
fuckwaf scan \
  --curl-file ./request.curl \
  --param id \
  --payload "' OR 1=1--" \
  --proxy-file ./proxies.txt \
  --proxy-mode round_robin \
  --authorized
```

`scan`、`send` 和 `fingerprint` 均支持 `--proxy`、`--proxy-file` 和 `--proxy-mode`。

## 交互式向导

第一次使用建议直接运行：

```bash
fuckwaf wizard
```

或：

```bash
python fuckwaf_wizard.py
```

向导会逐步询问授权、请求来源、测试动作、参数、Payload、WAF 策略和确认信息。

## 本地演示环境

仓库包含隔离的本地演示：

- 后端应用：`http://127.0.0.1:19080`
- 轻量 ML WAF：`http://127.0.0.1:19082`

详细启动方式见 [demo/README.md](demo/README.md)。

## 快速开始

### 1. 分析请求语义

```bash
fuckwaf inspect \
  --curl-file ./request.curl \
  --output ./runs/inspect
```

会识别 Query、Form、JSON、Multipart、Cookie、CSRF、认证字段、重复参数和协议特征。

### 2. 识别 WAF

```bash
fuckwaf fingerprint \
  --curl-file ./request.curl \
  --authorized
```

### 3. 探测 WAF 与后端解析可见性

```bash
fuckwaf visibility \
  --curl-file ./request.curl \
  --param id \
  --location form \
  --waf auto \
  --output ./runs/visibility \
  --authorized
```

重点结果是：

```text
PARSER_DIVERGENCE
```

它表示 WAF 没有拦截，并且后端观察到了 benign marker。

### 4. 自适应演化被拦截的 Payload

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

支持类型：

```text
sqli
xss
cmd
traversal
ssti
generic
```

### 5. 生成红蓝共用情报报告

```bash
fuckwaf intelligence \
  --visibility ./runs/visibility/visibility-report.json \
  --evolution ./runs/evolve/evolution-report.json \
  --send ./runs/send/send-report.json \
  --output ./runs/intelligence
```

报告会归纳：

- `TOKEN_NORMALIZATION_GAP`
- `PARSER_VISIBILITY_MISMATCH`
- `COMPRESSION_DECODE_MISMATCH`
- `REFLECTION_NOT_EXECUTION`

同时生成蓝队修复建议。

## SQL 差分

```bash
fuckwaf compare \
  --curl-file ./request.curl \
  --param id \
  --pair-set semantic \
  --waf auto \
  --authorized \
  --emit-raw-requests
```

更激进的 SQL 语义规避矩阵：

```bash
fuckwaf compare \
  --curl-file ./request.curl \
  --param id \
  --pair-set waf-evasion \
  --profile deep \
  --waf auto \
  --authorized
```

## 命令列表

| 命令 | 用途 |
|---|---|
| `wizard` | 交互式测试向导 |
| `dashboard` | 本地 Web 可视化工作台 |
| `inspect` | 本地请求语义分析 |
| `fingerprint` | WAF 与环境指纹 |
| `scan` | 策略与变异扫描 |
| `compare` | SQL true/false 差分 |
| `verify` | 漏洞 Marker 验证 |
| `send` | 按指定链路发送真实 Payload |
| `visibility` | WAF/后端解析可见性矩阵 |
| `evolve` | 反馈驱动的 Payload 演化 |
| `campaign` | 批量、重复和断点恢复测试 |
| `preflight` | Campaign 本地预检与请求量估算 |
| `intelligence` | 根因与蓝队修复建议 |
| `window-scan` | 检查窗口边界探测 |
| `calibrate` | 模型或规则漂移检测 |
| `origin-scan` | 明确提供的源站候选验证 |

## 输出目录

```text
runs/<name>/
├── report.json
├── summary.md
├── requests/
├── responses/
├── checkpoint.json
└── evidence-manifest.json
```

请求、响应和报告应视为敏感数据，不要提交到公开仓库。

## 项目结构

```text
wafprobe/       内部兼容 Python 包
  webui/        本地 Web 工作台页面
fuckwaf/        公开 Python 包入口
tests/          77 项自动化测试
docs/           中文快速开始与完整教程
demo/           隔离本地演示环境
assets/         README 视觉资产
examples/       请求与 Campaign 示例
```

## 文档

- [快速开始](docs/START_HERE.md)
- [完整中文教程](docs/USER_GUIDE.md)
- [Web 工作台跟练案例](docs/WEB_DEMO.md)
- [English README](README.en.md)
- [GitHub 发布说明](PUBLISHING.md)

## 测试

```bash
python -m unittest discover -s tests -v
```

当前状态：

```text
77 tests passed
Version 0.23.0
```

## 许可证

MIT
