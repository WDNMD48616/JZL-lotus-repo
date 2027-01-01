#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成 甲子莲 JZL-512 v1.0 的已知答案测试（KAT）文件 kat.json。

用法:  python make_kat.py [输出路径]
KAT 全部由 jzl.py 参考实现计算得到；test_jzl.py 会重新计算并逐一比对。
"""
from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

import jzl

HERE = Path(__file__).resolve().parent


def _state_hex(state) -> str:
    return struct.pack("<8Q", *state).hex()


def build_kat() -> dict:
    kat: dict = {
        "suite": "JZL-512 (甲子莲)",
        "version": "1.1.0",
        "description": "甲子莲 JZL-512 已知答案测试；字为小端序；AEAD 输出为 ct||tag(16 字节)；aead_kc 为可选密钥承诺包装 ct||tag||kc。",
        "parameters": {
            "state_bits": 512,
            "rate_bits": 256,
            "capacity_bits": 256,
            "rounds": jzl.ROUNDS,
            "key_bits": 256,
            "nonce_bits": 128,
            "tag_bits": 128,
            "rota": list(jzl.ROTA),
            "rotb": list(jzl.ROTB),
            "kmul": [f"{v:016x}" for v in jzl.KMUL],
            "rc": [f"{v:016x}" for v in jzl.RC],
            "round_labels": [jzl.ganzhi_name(i) for i in range(jzl.ROUNDS)],
        },
        "permutation": [],
        "aead": [],
        "aead_kc": [],
        "hash": [],
        "xof": [],
    }

    # ---- 置换 KAT ----
    perm_inputs = [
        ("all-zero", bytes(64)),
        ("all-ff", b"\xff" * 64),
        ("sequential-00-to-3f", bytes(range(64))),
        ("single-lsb-bit", b"\x01" + bytes(63)),
        ("alternating-aa55", bytes([0xAA, 0x55]) * 32),
    ]
    for name, data in perm_inputs:
        st = list(struct.unpack("<8Q", data))
        out = jzl.permute(st)
        kat["permutation"].append({
            "name": name,
            "input_hex": data.hex(),
            "output_hex": _state_hex(out),
            "inverse_of_output_hex": _state_hex(jzl.invert(out)),
        })

    # ---- AEAD KAT ----
    aead_vectors = [
        ("empty-all", bytes(32), bytes(16), b"", b""),
        ("empty-pt-with-ad", bytes(32), bytes(16), b"JZL-512 associated data", b""),
        ("zero-pt-17B-ad", bytes(32), bytes(16), b"A" * 17, bytes(32)),
        (
            "short-ascii",
            bytes(range(32)),
            bytes(range(16)),
            b"JZL-512 associated data",
            b"Hello, JZL-512!",
        ),
        (
            "one-block-no-ad",
            bytes([0x10]) * 32,
            bytes([0x20]) * 16,
            b"",
            bytes(range(32)),
        ),
        (
            "two-blocks-exact",
            bytes([0x10]) * 32,
            bytes([0x20]) * 16,
            b"",
            bytes(range(64)),
        ),
        (
            "multi-block-with-ad",
            bytes((i * 7 + 3) & 0xFF for i in range(32)),
            bytes((i * 11 + 5) & 0xFF for i in range(16)),
            bytes(range(48)),
            bytes(range(69)),
        ),
        (
            "long-with-ad",
            bytes((i * 13 + 1) & 0xFF for i in range(32)),
            bytes((i * 29 + 7) & 0xFF for i in range(16)),
            b"The quick brown fox jumps over the lazy dog. 0123456789",
            bytes((i * 37 + 11) & 0xFF for i in range(1000)),
        ),
    ]
    for name, key, nonce, ad, pt in aead_vectors:
        ct_tag = jzl.aead_encrypt(key, nonce, pt, ad)
        assert jzl.aead_decrypt(key, nonce, ct_tag, ad) == pt
        kat["aead"].append({
            "name": name,
            "key_hex": key.hex(),
            "nonce_hex": nonce.hex(),
            "ad_hex": ad.hex(),
            "plaintext_hex": pt.hex(),
            "ciphertext_and_tag_hex": ct_tag.hex(),
        })

    # ---- v1.1 可选密钥承诺包装的 KAT ----
    kc_names = ("empty-all", "short-ascii", "one-block-no-ad", "multi-block-with-ad")
    for name, key, nonce, ad, pt in [v for v in aead_vectors if v[0] in kc_names]:
        blob = jzl.aead_encrypt_kc(key, nonce, pt, ad)
        assert jzl.aead_decrypt_kc(key, nonce, blob, ad) == pt
        assert blob[:-jzl.KC_BYTES] == jzl.aead_encrypt(key, nonce, pt, ad)
        kat["aead_kc"].append({
            "name": name,
            "key_hex": key.hex(),
            "nonce_hex": nonce.hex(),
            "ad_hex": ad.hex(),
            "plaintext_hex": pt.hex(),
            "ciphertext_tag_kc_hex": blob.hex(),
        })

    # ---- HASH KAT ----
    hash_msgs = [
        ("empty", b""),
        ("abc", b"abc"),
        ("utf8", "JZL-512 (甲子莲) 测试向量".encode("utf-8")),
        ("sequential-64", bytes(range(64))),
        ("bytes-1000", bytes((i * 31 + 17) & 0xFF for i in range(1000))),
    ]
    for name, msg in hash_msgs:
        kat["hash"].append({
            "name": name,
            "msg_hex": msg.hex(),
            "digest_hex": jzl.hash256(msg).hex(),
        })

    # ---- XOF KAT ----
    xof_vectors = [("empty-3", b"", 3), ("abc-100", b"abc", 100), ("jzl-xof-64", b"JZL-XOF", 64)]
    for name, msg, outlen in xof_vectors:
        kat["xof"].append({
            "name": name,
            "msg_hex": msg.hex(),
            "outlen": outlen,
            "output_hex": jzl.xof(msg, outlen).hex(),
        })

    return kat


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "kat.json"
    kat = build_kat()
    out.write_text(json.dumps(kat, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
