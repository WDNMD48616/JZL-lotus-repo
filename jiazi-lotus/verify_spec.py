#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""核对 SPEC.md 中引用的 KAT 十六进制串、干支常量表与 kat.json / jzl.py 一致（忽略排版空白）。"""
from __future__ import annotations

import json
import re
from pathlib import Path

import jzl

HERE = Path(__file__).resolve().parent


def main() -> int:
    kat = json.loads((HERE / "kat.json").read_text(encoding="utf-8"))
    spec = (HERE / "SPEC.md").read_text(encoding="utf-8")
    hay = re.sub(r"\s+", "", spec)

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
        "hash/empty": hashes["empty"]["digest_hex"],
        "hash/abc": hashes["abc"]["digest_hex"],
        "xof/empty-3": xofs["empty-3"]["output_hex"],
        "xof/jzl-xof-64": xofs["jzl-xof-64"]["output_hex"],
        "aead_kc/empty-all/ct||tag||kc": aead_kc["empty-all"]["ciphertext_tag_kc_hex"],
    }
    ok = True
    for label, hexstr in expected.items():
        found = hexstr.lower() in hay
        print(("OK   " if found else "MISS ") + label)
        ok &= found

    for s in range(10):
        row = f"|{s}|{jzl.STEMS[s]}|{jzl.ROTA[s]}|{jzl.ROTB[s]}|"
        if row not in hay:
            print("MISS stem row", row)
            ok = False
    for b in range(12):
        row = f"|{b}|{jzl.BRANCHES[b]}|{jzl.KMUL[b]:016x}|"
        if row not in hay:
            print("MISS branch row", row)
            ok = False
    for t in range(60):
        if f"{jzl.RC[t]:016x}" not in hay:
            print("MISS RC", t, f"{jzl.RC[t]:016x}")
            ok = False
    for t in range(60):
        if jzl.ganzhi_name(t) not in hay:
            print("MISS round label", t, jzl.ganzhi_name(t))
            ok = False

    # kat.json 的轮标签/RC 必须与参考实现一致
    for t in range(60):
        if kat["parameters"]["round_labels"][t] != jzl.ganzhi_name(t):
            print("KAT round label mismatch", t)
            ok = False
        if kat["parameters"]["rc"][t] != f"{jzl.RC[t]:016x}":
            print("KAT RC mismatch", t)
            ok = False

    print("constants OK" if ok else "constants/vectors MISMATCH")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
