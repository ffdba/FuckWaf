# 本地演示环境

该目录包含隔离运行的本地演示：

- `app.py`：监听 `127.0.0.1:19080` 的测试应用。
- `ml_waf_proxy.py`：监听 `127.0.0.1:19082` 的轻量 ML/ONNX WAF。

该环境只用于本地测试和文档演示，不要暴露到公网。

## 安装依赖

```powershell
python -m pip install numpy onnxruntime requests
```

## 启动

终端 1：

```powershell
cd demo
python app.py
```

终端 2：

```powershell
cd demo
python ml_waf_proxy.py
```

## 测试地址

```text
http://127.0.0.1:19080/health
http://127.0.0.1:19080/product?id=1
http://127.0.0.1:19082/product?id=1
http://127.0.0.1:19082/search?q=hello
```

`19082` 会拦截部分攻击样本，并把放行的请求转发到 `19080`。

## 使用工作台或向导

```powershell
python -m fuckwaf dashboard
```

或：

```powershell
python -m fuckwaf wizard
```

## 重新训练模型

```powershell
cd demo
python mlwaf_train.py
```

该命令会更新 `mlwaf.onnx` 和 `mlwaf-metrics.json`。
