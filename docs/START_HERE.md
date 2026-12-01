# 快速开始

适用版本：`0.23.0`

## 1. 安装

要求 Python 3.10 或更高版本。

```powershell
git clone https://github.com/ffdba/FuckWaf.git
cd FuckWaf
python -m pip install -e .
python -m fuckwaf --version
```

## 2. 启动可视化工作台

```powershell
python -m fuckwaf dashboard
```

终端会输出：

```text
READY url=http://127.0.0.1:63124/?token=... port=63124
```

在浏览器打开该地址即可。

## 3. 导入请求

工作台支持三种输入：

### URL

填写完整 URL，选择请求方法。需要 Cookie、Authorization 或 JSON/Form 正文时，展开“请求头与正文”继续填写。

### 原始 HTTP

从 Burp 或 Yakit 直接复制完整请求，包括请求行、Host、Header、空行和正文。

### cURL

在 Burp、Yakit 或浏览器开发者工具中选择“Copy as cURL”，直接粘贴到页面。

## 4. 解析参数

点击 URL 输入框右侧的搜索按钮。页面会识别 Query、Form、JSON、Multipart、Cookie 等位置，并把优先级较高的参数填入“参数名”。

参数不符合预期时，手工修改“参数名”即可。

## 5. 选择测试模式

- `智能检测`：自动规划漏洞族，先生成控制请求，再根据 WAF 拦截情况进入绕过搜索或直接验证。
- `指纹识别`：只发送正常基线和良性探测请求，判断 WAF 类型。
- `变异扫描`：按解析差异、压缩、分块、方法转换、HPP 等策略发送候选请求。
- `直接发送`：按指定 payload 发送，用于验证已经发现的绕过链。

首次使用建议选择 `智能检测` 和 Payload 类型“自动规划”。工具会根据接口路径和参数名选择漏洞族，例如 `/file?name=` 优先测试路径穿越，`/product?id=` 优先测试 SQLi，`/search?q=` 优先进行浏览器 XSS 验证。

## 6. 启动并查看结果

1. 勾选“目标已获授权”。
2. 点击“启动”。
3. 在“实时事件”中查看每一次请求和判定。
4. 点击任意带响应的记录，切换到“响应”查看状态码、Header 和正文。
5. 任务完成后切换到“结果”查看结构化 JSON 和本地报告路径。

“响应”页会列出全部交换记录，每条记录都可以展开查看对应的请求包和响应包。任务完成后，“结果”页会先显示中文解读、关键证据和建议下一步，再显示原始 JSON。

HTTP 200 只表示服务器返回成功状态，不等于 WAF 被绕过或漏洞已经利用。重点查看：

- `BLOCKED`：请求被 WAF 拦截。
- `BYPASS_CANDIDATE`：WAF 判定与后端响应存在差异，需要人工复核。
- `WAF_BYPASS_ONLY`：请求可能穿过 WAF，但没有证明后端执行。
- `backend_observed`：响应中观察到了 marker。
- `verified`：响应正文出现 marker，并满足漏洞验证条件。

## 7. 导入代理池

进入左侧“代理池”，每行填写一个代理：

```text
http://127.0.0.1:8080
http://user:password@proxy.example:8080
https://proxy.example:8443
socks5://127.0.0.1:1080
socks5://user:password@127.0.0.1:1080
```

可以点击“导入文件”读取 `.txt`，然后：

1. 点击“连通性检查”确认代理端口是否可达。
2. 点击“应用到测试”。
3. 在“高级配置”中选择轮询或随机。
4. 启动新任务。

连通性检查只测试代理端口，不验证代理是否能访问目标站点。

## 8. 命令行方式

仍然可以使用原有命令：

```powershell
python -m fuckwaf fingerprint --curl-file .\request.curl --authorized

python -m fuckwaf scan `
  --curl-file .\request.curl `
  --param id `
  --payload "' OR 1=1--" `
  --proxy-file .\proxies.txt `
  --authorized
```

完整教程见 [USER_GUIDE.md](USER_GUIDE.md)。

完整的 Web 跟练案例见 [WEB_DEMO.md](WEB_DEMO.md)。
