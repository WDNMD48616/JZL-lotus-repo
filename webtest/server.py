#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ZHU-512 / 甲子莲 JZL-512 本地网页测试台（纯标准库）。

用法:
    python server.py [--port 8765] [--bind 127.0.0.1]
然后浏览器打开 http://127.0.0.1:8765

安全说明:
* 默认只绑定 127.0.0.1，不对外网开放；
* 不落盘、不记录输入内容，只负责调用本机 zhu.py / jzl.py；
* 两个算法都是自研研究型设计，未经独立密码分析，请勿用于保护真实数据。
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "zhu-512"))
sys.path.insert(0, str(ROOT / "jiazi-lotus"))

import jzl  # noqa: E402
import zhu  # noqa: E402

PAGE = (HERE / "index.html").read_bytes()
MAX_BODY = 4_000_000
MAX_XOF = 131072


def _hex(value, name: str) -> bytes:
    if value is None:
        return b""
    if not isinstance(value, str):
        raise ValueError(f"{name} 必须是十六进制字符串")
    s = "".join(value.split())
    if len(s) % 2:
        raise ValueError(f"{name} 的十六进制长度必须为偶数")
    try:
        return bytes.fromhex(s)
    except ValueError as exc:
        raise ValueError(f"{name} 不是合法的十六进制串") from exc


def run_request(req) -> str:
    if not isinstance(req, dict):
        raise ValueError("请求格式错误")
    alg = req.get("alg")
    op = req.get("op")
    mod = {"zhu": zhu, "jzl": jzl}.get(alg)
    if mod is None:
        raise ValueError("alg 必须是 zhu 或 jzl")

    data = _hex(req.get("data", ""), "data")

    if op == "hash":
        return mod.hash256(data).hex()

    if op == "xof":
        outlen = req.get("outlen", 64)
        if isinstance(outlen, bool) or not isinstance(outlen, (int, float)) or int(outlen) != outlen:
            raise ValueError("outlen 必须是整数")
        outlen = int(outlen)
        if not 0 <= outlen <= MAX_XOF:
            raise ValueError(f"outlen 必须在 0..{MAX_XOF} 之间")
        return mod.xof(data, outlen).hex()

    if op in ("perm", "perm-inv"):
        if len(data) != 64:
            raise ValueError("置换/逆置换需要恰好 64 字节（128 个 hex 字符）")
        state = list(struct.unpack("<8Q", data))
        out = mod.invert(state) if op == "perm-inv" else mod.permute(state)
        return struct.pack("<8Q", *out).hex()

    if op in ("aead-enc", "aead-dec"):
        key = _hex(req.get("key", ""), "key")
        nonce = _hex(req.get("nonce", ""), "nonce")
        ad = _hex(req.get("ad", ""), "ad")
        if op == "aead-enc":
            return mod.aead_encrypt(key, nonce, data, ad).hex()
        return mod.aead_decrypt(key, nonce, data, ad).hex()

    raise ValueError("未知操作 op")


class Handler(BaseHTTPRequestHandler):
    server_version = "CipherTestBench/1.0"

    def _send(self, status: int, body, ctype: str) -> None:
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            self._send(200, PAGE, "text/html; charset=utf-8")
        elif path == "/api/health":
            body = json.dumps({"ok": True, "zhu": zhu.__version__, "jzl": jzl.__version__}, ensure_ascii=False)
            self._send(200, body, "application/json; charset=utf-8")
        else:
            self._send(404, json.dumps({"ok": False, "error": "not found"}), "application/json; charset=utf-8")

    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path != "/api/run":
            self._send(404, json.dumps({"ok": False, "error": "not found"}), "application/json; charset=utf-8")
            return
        try:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0 or length > MAX_BODY:
                raise ValueError("请求体为空或过大")
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            result = run_request(req)
            self._send(200, json.dumps({"ok": True, "result": result}, ensure_ascii=False),
                       "application/json; charset=utf-8")
        except Exception as exc:  # 把认证失败/参数错误作为正常 JSON 返回给页面
            self._send(200, json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False),
                       "application/json; charset=utf-8")

    def log_message(self, fmt, *args) -> None:
        # 不打印请求内容，只打印方法/路径/状态
        sys.stderr.write("[webtest] " + (fmt % args) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser(description="ZHU-512 / 甲子莲 JZL-512 本地网页测试台")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--bind", default="127.0.0.1")
    args = ap.parse_args()

    httpd = ThreadingHTTPServer((args.bind, args.port), Handler)
    print(f"ZHU/JZL 本地测试台: http://{args.bind}:{args.port}  (Ctrl+C 退出)", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
