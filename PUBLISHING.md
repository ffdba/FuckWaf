# GitHub 发布说明

当前仓库主分支为 `main`。

## 创建远端仓库

在 GitHub 创建空仓库，不要预先添加 README、许可证或 `.gitignore`。

推荐仓库简介：

```text
FuckWaf：面向已授权安全测试的 WAF 差分智能测试平台，聚焦解析可见性、自适应 Payload 演化、可复现证据与红蓝共用根因分析。
```

推荐 Topics：

```text
security, waf, penetration-testing, http, http2, fuzzing, differential-testing, python, security-testing
```

## 推送

```powershell
cd .\FuckWaf
git remote add origin https://github.com/<账号>/FuckWaf.git
git push -u origin main
```

## 公开前检查

```powershell
git status
git ls-files
git diff --cached
```

确认仓库中不存在：

- 真实目标域名、生产请求或生产响应。
- Cookie、CSRF Token、Authorization、JWT 或 API Key。
- 运行日志、代理凭据、测试证据或与项目无关的个人材料。

`.gitignore` 已排除：

- `runs/`
- `web-runs/`
- `*.http`
- `*.curl`
- `*.log`
- `*.pid`
- `secret.txt`
- Python 与浏览器缓存

## Release

```powershell
git tag -a v0.22.2 -m "FuckWaf 0.22.2"
git push origin v0.22.2
```
