# 更新记录

## 0.23.0

- 新增自动攻击规划层，根据接口路径和参数名推断漏洞族。
- 新增路径穿越、SQLi、XSS、SSRF、命令注入和 SSTI 自动 Oracle。
- 新增控制请求反馈决策：被拦截时进入 WAF 绕过搜索，未拦截时直接验证。
- XSS 验证接入真实无头浏览器，只有 JavaScript 实际执行才确认成功。
- SQLi 支持布尔差分、数据库错误签名和延迟差分。
- 路径穿越支持 Linux 与 Windows 常见文件，并可识别 `win.ini` Marker。
- 命令注入统一使用安全 Echo Marker，不执行读取系统文件等危险命令。
- 自动化测试增加到 77 项。

## 0.22.2

- 新增五步操作流程提示，明确请求导入、参数解析、模式选择、授权启动和证据查看。
- 重新设计实时事件表，增加阶段、请求、HTTP 状态、判定和耗时列。
- 响应页改为全部请求/响应交换记录列表，支持按拦截/放行筛选和逐条折叠展开。
- 每条交换记录同时展示对应请求包与响应包，并支持分别复制。
- 结果页新增中文结论、关键证据、如何解读和建议下一步。
- 任务完成后自动切换到结果解读页。
- 修复页面刷新后访问令牌仍可从当前标签页恢复的问题。

## 0.22.1

- 修复 Web 工作台中 `0` 值扫描配置被默认值覆盖的问题。
- 用户手工填写的 Payload 不再自动追加 Marker，避免改变原始语义。
- 阳性对照响应加入 Web 实时事件流。
- 增加扫描配置和 Payload 保留测试，自动化测试增加到 71 项。

## 0.22.0

- 新增本地 Web 可视化工作台。
- 支持 URL、原始 HTTP 和 cURL 三种请求输入。
- 支持智能检测、指纹识别、变异扫描和直接发送四种任务模式。
- 使用 Server-Sent Events 实时显示请求进度、HTTP 响应、WAF 判定和报告结果。
- 新增 HTTP、HTTPS、SOCKS5 代理池导入、轮换和连通性检查。
- 新增代理用户名密码认证、HTTP CONNECT 隧道和 SOCKS5 协议支持。
- 命令行 `scan`、`send`、`fingerprint` 新增 `--proxy`、`--proxy-file` 和 `--proxy-mode`。
- 移除与运行无关的个人材料。
- 主要公开说明统一为中文，保留英文 README。
- 自动化测试增加到 69 项。

## 0.21.1

- 新增 `inspect` 请求语义分析。
- 新增 `intelligence` 红蓝共用根因报告。
- 新增 `visibility` 解析可见性探测。
- 新增 `evolve` 反馈驱动 Payload 演化。
- 新增 SQLi、XSS、命令注入、路径穿越和 SSTI 专用变异族。
- 明确区分 `waf_bypassed`、`backend_observed` 和 marker 位置。
- 新增 Campaign 断点恢复与 SHA256 证据清单。
- 新增原始 HTTP 与 cURL 导入。
- 新增 SafeLine 非标准状态页和 HTTP 200 自定义反自动化页面识别。
- 自动化测试增加到 63 项。

## 早期版本

- 初始 scan、compare、verify、send、fingerprint、origin-scan、window-scan 和 calibrate 工作流。
- HTTP/2、Chunked、gzip/deflate、Multipart、HPP 和自适应策略组合。
- 交互式向导和详细中文文档。

