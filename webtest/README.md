# 烛 × 甲子莲 · 本地网页测试台

ZHU-512（烛）与 甲子莲 JZL-512 的本地网页测试界面。纯 Python 标准库，无第三方依赖。

## 启动

```powershell
cd webtest
python server.py --port 8765 --bind 127.0.0.1
```

然后浏览器打开 **http://127.0.0.1:8765** 。按 Ctrl+C 退出。

- 只监听 `127.0.0.1`，不对外网开放。
- 不落盘、不记录输入内容；请求日志只含方法与路径。
- `--port` 可换端口，`--bind` 可换绑定地址（不建议改成 0.0.0.0）。

## 页面功能

| 操作 | 输入 | 输出 |
|---|---|---|
| AEAD 加密 | key(32B hex)、nonce(16B hex)、AD(hex)、明文(hex) | `ct‖tag`（tag 16 字节） |
| AEAD 解密 | 同加密，但“数据”填 `ct‖tag` | 恢复的明文；标签错误会显示“认证标签校验失败” |
| 哈希 | 消息(hex) | 32 字节摘要 |
| XOF | 消息(hex)、输出长度(0–131072) | 任意长度输出 |
| 置换 P / 逆置换 P⁻¹ | 恰好 64 字节状态(hex) | 64 字节状态 |

- 页面按钮“随机 key + nonce”会生成 32 字节密钥与 16 字节 nonce。
- 预设按钮“KAT：ZHU 空消息”“KAT：JZL 空消息”会自动填入全零 key/nonce、空 AD、空明文并运行，用于核对：
  - ZHU-512：`ct‖tag = 4fc708c388bd39d5ce33bc276536ada9`
  - JZL-512：`ct‖tag = 7e7dc20db814a6e3ef1c240623197a1c`
- “演示：加密后解密”会先加密当前明文，再把密文回填做解密，验证往返一致。

## 接口冒烟测试

需先启动服务器，然后另开终端：

```powershell
cd webtest
python smoke_test.py --url http://127.0.0.1:8765
```

覆盖：主页、`/api/health`、两套空消息 KAT、短消息 KAT、加解密往返、哈希、XOF、置换 P、错误十六进制、错误长度、超限 outlen、篡改标签拒绝。

## HTTP 接口（供脚本调用）

- `GET /api/health` → `{"ok": true, "zhu": "1.1.0", "jzl": "1.1.0"}`
- `POST /api/run`，请求 JSON：
  ```json
  {"alg": "zhu", "op": "aead-enc", "key": "<64 hex>", "nonce": "<32 hex>", "ad": "", "data": "<hex>"}
  ```
  `op` 取 `aead-enc`、`aead-dec`、`hash`、`xof`、`perm`、`perm-inv`；`xof` 另需 `outlen`。返回 `{"ok": true, "result": "<hex>"}` 或 `{"ok": false, "error": "..."}`。

## 重要提醒

ZHU-512 与 JZL-512 是自研研究型算法，**没有经过独立密码分析**，请勿用于保护真实数据。此页面只做本地演示与已知向量核对，不是安全性认证工具。算法边界分别见 `../zhu-512/SPEC.md` 与 `../jiazi-lotus/SPEC.md`。
