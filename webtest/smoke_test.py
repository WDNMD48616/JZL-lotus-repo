#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""对本地网页测试台做接口冒烟测试（需先启动 server.py）。

用法: python smoke_test.py [--url http://127.0.0.1:8765]
"""
from __future__ import annotations

import argparse
import json
import urllib.request


def call(base: str, payload: dict) -> dict:
    req = urllib.request.Request(
        base + "/api/run",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode("utf-8"))


def get(base: str, path: str) -> bytes:
    with urllib.request.urlopen(base + path, timeout=10) as r:
        return r.read()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8765")
    args = ap.parse_args()
    base = args.url.rstrip("/")

    html = get(base, "/").decode("utf-8")
    assert "密码测试台" in html and "JZL-512" in html and "ZHU-512" in html
    health = json.loads(get(base, "/api/health").decode("utf-8"))
    assert health == {"ok": True, "zhu": "1.1.0", "jzl": "1.1.0"}, health

    key32 = "00" * 32
    nonce16 = "00" * 16

    # --- KAT: empty messages ---
    for alg, expected in (("zhu", "4fc708c388bd39d5ce33bc276536ada9"),
                          ("jzl", "7e7dc20db814a6e3ef1c240623197a1c")):
        r = call(base, {"alg": alg, "op": "aead-enc", "key": key32, "nonce": nonce16, "ad": "", "data": ""})
        assert r == {"ok": True, "result": expected}, (alg, r)

    # --- KAT: short ASCII vector ---
    zhu_short = {
        "alg": "zhu", "op": "aead-enc",
        "key": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "nonce": "000102030405060708090a0b0c0d0e0f",
        "ad": "5a48552d353132206173736f6369617465642064617461",
        "data": "48656c6c6f2c205a48552d35313221",
    }
    r = call(base, zhu_short)
    assert r == {"ok": True, "result": "32d3621638d8d5a7b773c93507f7ca9d64573668022eeab74c1203b3e32732"}, r

    # --- decrypt roundtrip ---
    dec = dict(zhu_short, op="aead-dec", data=r["result"])
    r2 = call(base, dec)
    assert r2 == {"ok": True, "result": "48656c6c6f2c205a48552d35313221"}, r2

    jzl_short = {
        "alg": "jzl", "op": "aead-enc",
        "key": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "nonce": "000102030405060708090a0b0c0d0e0f",
        "ad": "4a5a4c2d353132206173736f6369617465642064617461",
        "data": "48656c6c6f2c204a5a4c2d35313221",
    }
    r = call(base, jzl_short)
    assert r == {"ok": True, "result": "851fe15bda2c5bc78c246457f3cf2230452ff16f3df00cbe9120b4ef3a801f"}, r
    dec = dict(jzl_short, op="aead-dec", data=r["result"])
    assert call(base, dec)["result"] == "48656c6c6f2c204a5a4c2d35313221"

    # --- hash / xof / perm ---
    assert call(base, {"alg": "zhu", "op": "hash", "data": "616263"})["result"] == \
        "9234b0ab30461544c76ab873317f4cd725786cbb4c38ed1cadc7474a5cde4bf7"
    assert call(base, {"alg": "jzl", "op": "hash", "data": "616263"})["result"] == \
        "37dc4e66aaac6c829718bbbefd6d47efc19dab23d5eb85295207fa3ad63bd704"
    zhu_xof = call(base, {"alg": "zhu", "op": "xof", "data": "616263", "outlen": 100})
    assert zhu_xof["result"].startswith("91ccb3fd581a4a15") and len(zhu_xof["result"]) == 200
    jzl_xof = call(base, {"alg": "jzl", "op": "xof", "data": "616263", "outlen": 100})
    assert jzl_xof["result"].startswith("b2ecc96f48c44bba") and len(jzl_xof["result"]) == 200
    for alg, expected in (
        ("zhu", "d2547d419f4f57d841b658ad529cf055cda0a64bbf338868cb2ca1047d83fb37cf023ca8b095fe926a17d3fd28c228ff9793bf8c620b22ef8e21f25ecd6b709e"),
        ("jzl", "7c35c0d5828ae206a00c44add83c0d0d0098dadc90801b949761c56b50d3df06015390cbdb2d2ba3fb88b3c04ae2ee93ee1818fb4af068346ade9cb5660472f2"),
    ):
        r = call(base, {"alg": alg, "op": "perm", "data": "00" * 64})
        assert r == {"ok": True, "result": expected}, (alg, r)

    # --- error handling ---
    bad = dict(zhu_short, op="aead-dec", data="4fc708c388bd39d5ce33bc276536ada8")
    r = call(base, dict(bad, key=key32, nonce=nonce16, ad=""))
    assert r["ok"] is False and "认证标签" in r["error"], r
    r = call(base, {"alg": "zhu", "op": "hash", "data": "xyz"})
    assert r["ok"] is False and "十六进制" in r["error"], r
    r = call(base, {"alg": "jzl", "op": "perm", "data": "00" * 63})
    assert r["ok"] is False and "64 字节" in r["error"], r
    r = call(base, {"alg": "zhu", "op": "xof", "data": "", "outlen": 999999})
    assert r["ok"] is False and "outlen" in r["error"], r

    print("webtest smoke OK: health, empty KATs, short KATs, roundtrip, hash, xof, perm, error paths")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
