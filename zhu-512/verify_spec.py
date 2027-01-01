#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""核对 SPEC.md 中引用的 KAT 十六进制串与 kat.json / 参考实现一致（忽略排版空白）。"""
from __future__ import annotations

import json
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main() -> int:
    kat = json.loads((HERE / "kat.json").read_text(encoding="utf-8"))
    spec = (HERE / "SPEC.md").read_text(encoding="utf-8")
    hay = re.sub(r"\s+", "", spec)  # 去掉所有空白（含换行），排版折行不影响比对

    perm = {v["name"]: v for v in kat["permutation"]}
    aead = {v["name"]: v for v in kat["aead"]}
    hashes = {v["name"]: v for v in kat["hash"]}
    xofs = {v["name"]: v for v in kat["xof"]}
    aead_kc = {v["name"]: v for v in kat["aead_kc"]}

    expected = {
        "perm/all-zero/output": perm["all-zero"]["output_hex"],
        "aead/empty-all/ct||tag": aead["empty-all"]["ciphertext_and_tag_hex"],
        "aead/short-ascii/ct||tag": aead["short-ascii"]["ciphertext_and_tag_hex"],
        "aead/one-block-no-ad/ct||tag": aead["one-block-no-ad"]["ciphertext_and_tag_hex"],
        "aead/short-ascii/key": aead["short-ascii"]["key_hex"],
        "aead/short-ascii/nonce": aead["short-ascii"]["nonce_hex"],
        "aead/short-ascii/ad": aead["short-ascii"]["ad_hex"],
        "aead/short-ascii/pt": aead["short-ascii"]["plaintext_hex"],
        "aead/one-block-no-ad/key": aead["one-block-no-ad"]["key_hex"],
        "aead/one-block-no-ad/nonce": aead["one-block-no-ad"]["nonce_hex"],
        "hash/empty": hashes["empty"]["digest_hex"],
        "hash/abc": hashes["abc"]["digest_hex"],
        "xof/empty-3": xofs["empty-3"]["output_hex"],
        "xof/abc-100": xofs["abc-100"]["output_hex"],
        "aead_kc/empty-all/ct||tag||kc": aead_kc["empty-all"]["ciphertext_tag_kc_hex"],
    }
    ok = True
    for label, hexstr in expected.items():
        found = hexstr.lower() in hay
        print(("OK   " if found else "MISS ") + label)
        ok &= found

    # 规范第 4 节的常量表也要出现在 kat.json 的 parameters 中
    params = kat["parameters"]
    for i, rc in enumerate(params["rc"]):
        if rc not in hay:
            print(f"MISS rc[{i}]={rc}")
            ok = False
    for i, km in enumerate(params["kmul"]):
        if km not in hay:
            print(f"MISS kmul[{i}]={km}")
            ok = False
    print("constants OK" if ok else "constants/vectors MISMATCH")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
