#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ZHU-512（烛）—— 自研 ARX-Feistel 海绵密码套件 · 参考实现 v1.1

本文件是 ZHU-512 v1.1 的权威参考实现，只使用 Python 标准库。
v1.1 在 v1.0 之上只做两类向后兼容的增量：
  * 置换 P 与 AEAD/哈希/XOF 的输入输出逐位不变（v1.0 KAT 全部继续成立），
    仅把 permute() 换成数学等价的优化写法，并保留 permute_reference() 对照规范；
  * 新增可选的"带密钥承诺"AEAD 包装 aead_encrypt_kc()/aead_decrypt_kc()，
    线格式为 ct || tag(16 字节) || kc(32 字节)。

原语清单
--------
permute(state)                    512 位置换 P（输入 8 个 64 位字组成的序列）
invert(state)                     P 的逆置换 P^-1
round_function(r0,r1,r2,r3,rnd)   第 rnd 轮的轮函数 F（4 字 -> 4 字）
aead_encrypt(k, n, m, ad)         ZHU-AEAD-256：返回 ct || tag(16 字节)
aead_decrypt(k, n, ct||tag, ad)   认证解密；失败抛 AuthenticationError
aead_encrypt_kc(k, n, m, ad)      v1.1 可选：返回 ct || tag(16) || kc(32 字节)
aead_decrypt_kc(k, n, ct||tag||kc, ad)  v1.1 可选：先验承诺再认证解密
hash256(msg)                      ZHU-HASH-256：32 字节摘要
xof(msg, outlen)                  ZHU-XOF：任意长度输出

记号与约定
----------
* 字 w 为 64 位无符号整数，所有加法均为模 2^64 加法（代码中 & MASK）。
* ROTL(x, r) 为 64 位循环左移 r 位；xor 记为 ^。
* 字 <-> 字节：小端序（little-endian），即字节序列 b[0] 是字的最低字节。
* "||" 表示字节串拼接。
* 状态 S = (x0,...,x7)，速率部分 r = 256 位（x0..x3），容量部分 c = 256 位（x4..x7）。

本实现与 SPEC.md 一一对应；测试与已知答案见 test_zhu.py / kat.json。
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import struct
import sys

__version__ = "1.1.0"

# ---------------------------------------------------------------------------
# 全局参数
# ---------------------------------------------------------------------------
MASK = (1 << 64) - 1

KEY_BYTES = 32          # 256 位密钥
NONCE_BYTES = 16        # 128 位随机数
TAG_BYTES = 16          # 128 位认证标签
RATE_BYTES = 32         # 256 位速率（每块 32 字节）
STATE_WORDS = 8         # 8 x 64 = 512 位状态

ROUNDS = 16             # Feistel 轮数
SPARKS = 6              # 轮函数 F 内的"火花步"次数
MUL_COUNT = 8           # 奇数乘法常量个数

# 域分离用的 64 位 IV 常量（直接给出数值）
IV_AEAD_A = 0x5A48552D41454144   # ASCII "ZHU-AEAD"
IV_AEAD_B = 0x5A48552D4D4F4445   # ASCII "ZHU-MODE"
IV_HASH = 0x5A48552D48415348     # ASCII "ZHU-HASH"
IV_XOF = 0x5A48552D584F4631      # ASCII "ZHU-XOF1"


# ---------------------------------------------------------------------------
# 常量派生（Nothing-up-my-sleeve：SHA-256 域标签 + 序号）
# ---------------------------------------------------------------------------
def _derive_const(domain: bytes, index: int) -> int:
    """BE64( SHA-256(domain || index)[0:8] )，index 为单字节。"""
    digest = hashlib.sha256(domain + bytes([index])).digest()
    return int.from_bytes(digest[:8], "big")


RC = tuple(_derive_const(b"ZHU-512-RC", i) for i in range(ROUNDS))
KMUL = tuple(_derive_const(b"ZHU-512-MUL", i) | 1 for i in range(MUL_COUNT))

# 每轮 F 中按顺序使用的 6 个乘法常量（供 permute() 的优化实现直接迭代）
_KR = tuple(tuple(KMUL[(rnd + j) % MUL_COUNT] for j in range(SPARKS)) for rnd in range(ROUNDS))


# ---------------------------------------------------------------------------
# 基本运算
# ---------------------------------------------------------------------------
def rotl(x: int, r: int) -> int:
    """64 位循环左移。"""
    return ((x << r) | (x >> (64 - r))) & MASK


def spark(a: int, b: int, c: int, d: int, k: int) -> tuple[int, int, int, int]:
    """火花步：一次非线性的四字混合。k 必须为奇数（规范中固定为奇数常量）。

    操作序列（全部模 2^64 / 64 位）：
        1. a <- a + b
        2. d <- ROTL(d ^ a, 29)
        3. c <- c + d
        4. b <- ROTL(b ^ c, 41)
        5. a <- (a ^ ROTL(b, 17)) * k
        6. d <- d + a
        7. c <- ROTL(c ^ d, 55)
    输出 (a, b, c, d)。
    """
    a = (a + b) & MASK
    d = rotl(d ^ a, 29)
    c = (c + d) & MASK
    b = rotl(b ^ c, 41)
    a = (((a ^ rotl(b, 17)) * k) & MASK)
    d = (d + a) & MASK
    c = rotl(c ^ d, 55)
    return a, b, c, d


def round_function(r0: int, r1: int, r2: int, r3: int, rnd: int) -> tuple[int, int, int, int]:
    """第 rnd 轮（0..15）的轮函数 F：4 字 -> 4 字。F 无需可逆（Feistel 结构保证整体可逆）。"""
    a, b, c, d = r0 ^ RC[rnd], r1, r2, r3
    for j in range(SPARKS):
        a, b, c, d = spark(a, b, c, d, KMUL[(rnd + j) % MUL_COUNT])
        a, b, c, d = b, c, d, a          # 字位置循环移位
    return a, b, c, d


# ---------------------------------------------------------------------------
# 置换 P 及其逆
# ---------------------------------------------------------------------------
def permute(state) -> list[int]:
    """ZHU-512 置换 P（v1.1 等价优化实现，输出与 v1.0 的 permute_reference 逐位相同）。

    这里把 spark/round_function 内联展开成局部变量运算，语义与规范第 5 节一致：
    每轮 F 做 6 次火花步（每次之后字位置循环移位），再进入 Feistel 更新。
    """
    if len(state) != STATE_WORDS:
        raise ValueError("permute() 需要 8 个 64 位字")
    l0, l1, l2, l3, r0, r1, r2, r3 = state
    m = MASK
    rc = RC
    sched = _KR

    for rnd in range(ROUNDS):
        a = r0 ^ rc[rnd]
        b = r1
        c = r2
        d = r3
        for k in sched[rnd]:
            a = (a + b) & m
            t = d ^ a
            d = ((t << 29) | (t >> 35)) & m
            c = (c + d) & m
            t = b ^ c
            b = ((t << 41) | (t >> 23)) & m
            t = a ^ (((b << 17) | (b >> 47)) & m)
            a = (t * k) & m
            d = (d + a) & m
            t = c ^ d
            c = ((t << 55) | (t >> 9)) & m
            a, b, c, d = b, c, d, a
        n0 = l0 ^ a
        n1 = l1 ^ b
        n2 = l2 ^ c
        n3 = l3 ^ d
        l0, l1, l2, l3 = r0, r1, r2, r3
        r0, r1, r2, r3 = n0, n1, n2, n3

    return [l0, l1, l2, l3, r0, r1, r2, r3]


def permute_reference(state) -> list[int]:
    """v1.0 的直接写法：逐次调用 round_function()，用于和 SPEC 第 5 节逐行对照。"""
    if len(state) != STATE_WORDS:
        raise ValueError("permute() 需要 8 个 64 位字")
    l0, l1, l2, l3 = state[0], state[1], state[2], state[3]
    r0, r1, r2, r3 = state[4], state[5], state[6], state[7]

    for rnd in range(ROUNDS):
        f0, f1, f2, f3 = round_function(r0, r1, r2, r3, rnd)
        # (L, R) -> (R, L ^ F(R))
        l0, l1, l2, l3, r0, r1, r2, r3 = (
            r0, r1, r2, r3,
            l0 ^ f0, l1 ^ f1, l2 ^ f2, l3 ^ f3,
        )

    return [l0, l1, l2, l3, r0, r1, r2, r3]


def invert(state) -> list[int]:
    """置换 P 的逆 P^-1。"""
    if len(state) != STATE_WORDS:
        raise ValueError("invert() 需要 8 个 64 位字")
    l0, l1, l2, l3 = state[0], state[1], state[2], state[3]
    r0, r1, r2, r3 = state[4], state[5], state[6], state[7]

    for rnd in range(ROUNDS - 1, -1, -1):
        # 当前为 (L_{r+1}, R_{r+1})；由 R_r = L_{r+1}, L_r = R_{r+1} ^ F(R_r) 还原
        f0, f1, f2, f3 = round_function(l0, l1, l2, l3, rnd)
        l0, l1, l2, l3, r0, r1, r2, r3 = (
            r0 ^ f0, r1 ^ f1, r2 ^ f2, r3 ^ f3,
            l0, l1, l2, l3,
        )

    return [l0, l1, l2, l3, r0, r1, r2, r3]


# ---------------------------------------------------------------------------
# 字节/字 转换与填充
# ---------------------------------------------------------------------------
def bytes_to_words(b: bytes) -> list[int]:
    """32 字节 -> 4 个字（小端序）。"""
    if len(b) != RATE_BYTES:
        raise ValueError("需要 32 字节")
    return list(struct.unpack("<4Q", b))


def words_to_bytes(w) -> bytes:
    """4 个字 -> 32 字节（小端序）。"""
    return struct.pack("<4Q", w[0], w[1], w[2], w[3])


def pad10star(data: bytes) -> bytes:
    """10* 填充：追加 0x80 后补 0x00 至 32 字节的整数倍。
    若 len(data) 已是 32 的倍数，则额外追加一整块填充块。"""
    rem = len(data) % RATE_BYTES
    return data + b"\x80" + b"\x00" * ((RATE_BYTES - 1 - rem) % RATE_BYTES)


def _as_bytes(value, name: str) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{name} 必须是 bytes/bytearray/memoryview，实际为 {type(value).__name__}")


# ---------------------------------------------------------------------------
# ZHU-AEAD-256
# ---------------------------------------------------------------------------
class AuthenticationError(Exception):
    """认证标签校验失败（密文、标签、AD、nonce 或密钥被改动）。"""


def _check_key_nonce(key, nonce) -> tuple[bytes, bytes]:
    key = _as_bytes(key, "key")
    nonce = _as_bytes(nonce, "nonce")
    if len(key) != KEY_BYTES:
        raise ValueError(f"key 必须为 {KEY_BYTES} 字节（256 位）")
    if len(nonce) != NONCE_BYTES:
        raise ValueError(f"nonce 必须为 {NONCE_BYTES} 字节（128 位）")
    return key, nonce


def _aead_init(key: bytes, nonce: bytes) -> list[int]:
    kw = struct.unpack("<4Q", key)
    nw = struct.unpack("<2Q", nonce)
    # 初始状态（各字段依次为）：IV_A || N0 || N1 || K0 || K1 || K2 || K3 || IV_B
    state = permute([IV_AEAD_A, nw[0], nw[1], kw[0], kw[1], kw[2], kw[3], IV_AEAD_B])
    # 将密钥异或进容量部分
    state[4] ^= kw[0]
    state[5] ^= kw[1]
    state[6] ^= kw[2]
    state[7] ^= kw[3]
    return state


def _absorb_ad(state: list[int], ad: bytes) -> list[int]:
    # 空 AD 不吸收任何块；非空 AD 以 10* 填充后吸收
    if ad:
        padded = pad10star(ad)
        for off in range(0, len(padded), RATE_BYTES):
            w = struct.unpack("<4Q", padded[off:off + RATE_BYTES])
            state[0] ^= w[0]
            state[1] ^= w[1]
            state[2] ^= w[2]
            state[3] ^= w[3]
            state = permute(state)
    # AD 阶段结束的域分离标志（异或进容量最后一个字的最低位）
    state[7] ^= 0x1
    return state


def _duplex_encrypt(state: list[int], pt: bytes) -> tuple[bytes, list[int]]:
    padded = pad10star(pt)
    total = len(pt)
    out = bytearray()

    for off in range(0, len(padded), RATE_BYTES):
        take = max(0, min(RATE_BYTES, total - off))
        block = padded[off:off + RATE_BYTES]
        sb = struct.pack("<4Q", state[0], state[1], state[2], state[3])
        cb = bytes(x ^ y for x, y in zip(sb, block))       # C_full = rate XOR P_full
        state[0], state[1], state[2], state[3] = struct.unpack("<4Q", cb)
        out += cb[:take]                                    # 填充字节不输出
        state = permute(state)

    return bytes(out), state


def _duplex_decrypt(state: list[int], ct: bytes) -> tuple[bytes, list[int]]:
    total = len(ct)
    padded_len = (total // RATE_BYTES + 1) * RATE_BYTES     # 填充后总长（至少一块）
    pad_block = b"\x80" + b"\x00" * (RATE_BYTES - 1)
    out = bytearray()

    for off in range(0, padded_len, RATE_BYTES):
        take = max(0, min(RATE_BYTES, total - off))
        rb = struct.pack("<4Q", state[0], state[1], state[2], state[3])

        if take == RATE_BYTES:
            # 完整密文块：P = rate XOR C，速率部分更新为 C
            cw = ct[off:off + RATE_BYTES]
            out += bytes(x ^ y for x, y in zip(rb, cw))
            state[0], state[1], state[2], state[3] = struct.unpack("<4Q", cw)
        else:
            # 最后一块（含填充）：已知密文明文字节为 C[:take]，
            # 填充区明文字节固定为 0x80 00..00，于是 C_full = rate XOR P_full。
            known = ct[off:off + take]
            full = bytearray(RATE_BYTES)
            full[:take] = known
            for i in range(take, RATE_BYTES):
                full[i] = rb[i] ^ pad_block[i - take]
            full_b = bytes(full)
            pw = bytes(x ^ y for x, y in zip(rb, full_b))
            out += pw[:take]
            state[0], state[1], state[2], state[3] = struct.unpack("<4Q", full_b)

        state = permute(state)

    return bytes(out), state


def _aead_finalize(state: list[int], key: bytes) -> bytes:
    kw = struct.unpack("<4Q", key)
    state[4] ^= kw[0]
    state[5] ^= kw[1]
    state[6] ^= kw[2]
    state[7] ^= kw[3]
    state = permute(state)
    # 标签取容量部分的前 128 位（x4, x5），小端序
    return struct.pack("<2Q", state[4], state[5])


def aead_encrypt(key, nonce, plaintext, associated_data=b"") -> bytes:
    """ZHU-AEAD-256 加密。返回 ciphertext || tag，其中 tag 为 16 字节。

    key: 32 字节；nonce: 16 字节（同一密钥下绝不可重复）；plaintext / associated_data: bytes-like。
    """
    key, nonce = _check_key_nonce(key, nonce)
    pt = _as_bytes(plaintext, "plaintext")
    ad = _as_bytes(associated_data, "associated_data")

    state = _aead_init(key, nonce)
    state = _absorb_ad(state, ad)
    ct, state = _duplex_encrypt(state, pt)
    tag = _aead_finalize(state, key)
    return ct + tag


def aead_decrypt(key, nonce, ciphertext, associated_data=b"") -> bytes:
    """ZHU-AEAD-256 认证解密。ciphertext 为 encrypt() 的完整输出（ct || tag）。

    标签不匹配时抛 AuthenticationError，且不会返回任何明文。
    """
    key, nonce = _check_key_nonce(key, nonce)
    data = _as_bytes(ciphertext, "ciphertext")
    ad = _as_bytes(associated_data, "associated_data")
    if len(data) < TAG_BYTES:
        raise AuthenticationError("输入长度不足，缺少认证标签")

    body, tag = data[:-TAG_BYTES], data[-TAG_BYTES:]
    state = _aead_init(key, nonce)
    state = _absorb_ad(state, ad)
    pt, state = _duplex_decrypt(state, body)
    expected = _aead_finalize(state, key)
    if not hmac.compare_digest(expected, tag):
        raise AuthenticationError("认证标签校验失败")
    return pt


# ---------------------------------------------------------------------------
# v1.1 扩展：带密钥承诺（key commitment）的 AEAD 包装
# 线格式：ct || tag(16 字节) || kc(32 字节)。核心 P 与基础 AEAD 完全不变。
# ---------------------------------------------------------------------------
KC_BYTES = 32
_KC_SUBKEY_LABEL = b"ZHU-512-KC-SUBKEY-v1"
_KC_LABEL = b"ZHU-512-KC-v1\x00"


def _kc_subkey(key: bytes) -> bytes:
    """承诺专用子密钥 Kc = HMAC-SHA-256(K, "ZHU-512-KC-SUBKEY-v1")。"""
    return hmac.new(key, _KC_SUBKEY_LABEL, hashlib.sha256).digest()


def _kc_value(key: bytes, nonce: bytes, ad: bytes, ct: bytes, tag: bytes) -> bytes:
    """kc = HMAC-SHA-256(Kc, 域标签 || len(ad) || len(ct) || len(tag) || nonce || ad || ct || tag)。
    三个长度字段编码为小端 64 位整数（struct "<QQQ"），以消除拼接歧义。"""
    h = hmac.new(_kc_subkey(key), _KC_LABEL, hashlib.sha256)
    h.update(struct.pack("<QQQ", len(ad), len(ct), len(tag)))
    h.update(nonce)
    h.update(ad)
    h.update(ct)
    h.update(tag)
    return h.digest()


def aead_encrypt_kc(key, nonce, plaintext, associated_data=b"") -> bytes:
    """v1.1 可选包装：带密钥承诺的 AEAD 加密，返回 ct || tag(16) || kc(32)。

    与 aead_encrypt 相比只多末尾 32 字节承诺值；前 |ct|+16 字节与 v1.0 输出完全相同。
    承诺层依赖 HMAC-SHA-256（标准库），是相对核心算法新增的假设，见 SPEC 第 12 节。
    """
    key, nonce = _check_key_nonce(key, nonce)
    pt = _as_bytes(plaintext, "plaintext")
    ad = _as_bytes(associated_data, "associated_data")
    ct_tag = aead_encrypt(key, nonce, pt, ad)
    ct, tag = ct_tag[:-TAG_BYTES], ct_tag[-TAG_BYTES:]
    return ct_tag + _kc_value(key, nonce, ad, ct, tag)


def aead_decrypt_kc(key, nonce, ciphertext, associated_data=b"") -> bytes:
    """v1.1 可选包装：先校验密钥承诺值，再走 v1.0 的认证解密。任何失败抛 AuthenticationError。"""
    key, nonce = _check_key_nonce(key, nonce)
    data = _as_bytes(ciphertext, "ciphertext")
    ad = _as_bytes(associated_data, "associated_data")
    if len(data) < TAG_BYTES + KC_BYTES:
        raise AuthenticationError("输入长度不足，缺少认证标签或密钥承诺值")
    kc = data[-KC_BYTES:]
    ct_tag = data[:-KC_BYTES]
    ct, tag = ct_tag[:-TAG_BYTES], ct_tag[-TAG_BYTES:]
    expected = _kc_value(key, nonce, ad, ct, tag)
    if not hmac.compare_digest(expected, kc):
        raise AuthenticationError("密钥承诺校验失败")
    return aead_decrypt(key, nonce, ct_tag, ad)


# ---------------------------------------------------------------------------
# ZHU-HASH-256 与 ZHU-XOF
# ---------------------------------------------------------------------------
def _sponge_init(iv: int) -> list[int]:
    return permute([iv, 0, 0, 0, 0, 0, 0, 0])


def _sponge_absorb(state: list[int], data: bytes) -> list[int]:
    padded = pad10star(data)
    for off in range(0, len(padded), RATE_BYTES):
        w = struct.unpack("<4Q", padded[off:off + RATE_BYTES])
        state[0] ^= w[0]
        state[1] ^= w[1]
        state[2] ^= w[2]
        state[3] ^= w[3]
        state = permute(state)
    return state


def hash256(msg) -> bytes:
    """ZHU-HASH-256：返回 32 字节摘要。"""
    data = _as_bytes(msg, "msg")
    state = _sponge_absorb(_sponge_init(IV_HASH), data)
    return struct.pack("<4Q", state[0], state[1], state[2], state[3])


def xof(msg, outlen: int) -> bytes:
    """ZHU-XOF：对 msg 产出 outlen 字节（outlen 可为 0）。"""
    data = _as_bytes(msg, "msg")
    if not isinstance(outlen, int) or isinstance(outlen, bool) or outlen < 0:
        raise ValueError("outlen 必须是非负整数")
    state = _sponge_absorb(_sponge_init(IV_XOF), data)
    out = bytearray()
    while len(out) < outlen:
        out += struct.pack("<4Q", state[0], state[1], state[2], state[3])
        if len(out) < outlen:
            state = permute(state)
    return bytes(out[:outlen])


# ---------------------------------------------------------------------------
# 命令行接口（演示用）
# ---------------------------------------------------------------------------
def _hexarg(s: str) -> bytes:
    try:
        return bytes.fromhex(s)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("需要合法十六进制串") from exc


def _main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="zhu.py", description="ZHU-512 (烛) 参考实现 v1.0")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_enc = sub.add_parser("aead-enc", help="AEAD 加密：输出 ct||tag 的十六进制")
    p_enc.add_argument("--key", type=_hexarg, required=True)
    p_enc.add_argument("--nonce", type=_hexarg, required=True)
    p_enc.add_argument("--ad", type=_hexarg, default=b"")
    p_enc.add_argument("--pt", type=_hexarg, required=True)

    p_dec = sub.add_parser("aead-dec", help="AEAD 解密：输入 ct||tag 的十六进制")
    p_dec.add_argument("--key", type=_hexarg, required=True)
    p_dec.add_argument("--nonce", type=_hexarg, required=True)
    p_dec.add_argument("--ad", type=_hexarg, default=b"")
    p_dec.add_argument("--ct", type=_hexarg, required=True)

    p_enck = sub.add_parser("aead-enc-kc", help="带密钥承诺的 AEAD 加密：输出 ct||tag||kc 的十六进制")
    p_enck.add_argument("--key", type=_hexarg, required=True)
    p_enck.add_argument("--nonce", type=_hexarg, required=True)
    p_enck.add_argument("--ad", type=_hexarg, default=b"")
    p_enck.add_argument("--pt", type=_hexarg, required=True)

    p_deck = sub.add_parser("aead-dec-kc", help="带密钥承诺的 AEAD 解密：输入 ct||tag||kc 的十六进制")
    p_deck.add_argument("--key", type=_hexarg, required=True)
    p_deck.add_argument("--nonce", type=_hexarg, required=True)
    p_deck.add_argument("--ad", type=_hexarg, default=b"")
    p_deck.add_argument("--ct", type=_hexarg, required=True)

    p_hash = sub.add_parser("hash", help="ZHU-HASH-256，输入十六进制")
    p_hash.add_argument("--msg", type=_hexarg, required=True)

    p_xof = sub.add_parser("xof", help="ZHU-XOF，输入十六进制与输出字节数")
    p_xof.add_argument("--msg", type=_hexarg, required=True)
    p_xof.add_argument("--len", type=int, required=True, dest="outlen")

    p_perm = sub.add_parser("perm", help="对 64 字节状态施加 P（或 --inv 施加 P^-1）")
    p_perm.add_argument("--in", type=_hexarg, required=True, dest="inp")
    p_perm.add_argument("--inv", action="store_true")

    p_test = sub.add_parser("selftest", help="运行内建冒烟自检")

    args = parser.parse_args(argv)

    try:
        if args.cmd == "aead-enc":
            print(aead_encrypt(args.key, args.nonce, args.pt, args.ad).hex())
        elif args.cmd == "aead-dec":
            print(aead_decrypt(args.key, args.nonce, args.ct, args.ad).hex())
        elif args.cmd == "aead-enc-kc":
            print(aead_encrypt_kc(args.key, args.nonce, args.pt, args.ad).hex())
        elif args.cmd == "aead-dec-kc":
            print(aead_decrypt_kc(args.key, args.nonce, args.ct, args.ad).hex())
        elif args.cmd == "hash":
            print(hash256(args.msg).hex())
        elif args.cmd == "xof":
            print(xof(args.msg, args.outlen).hex())
        elif args.cmd == "perm":
            if len(args.inp) != 64:
                raise ValueError("状态必须为 64 字节")
            state = list(struct.unpack("<8Q", args.inp))
            out = invert(state) if args.inv else permute(state)
            print(struct.pack("<8Q", *out).hex())
        elif args.cmd == "selftest":
            return _selftest()
    except (ValueError, TypeError, AuthenticationError) as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 2
    return 0


def _selftest() -> int:
    import os

    key = os.urandom(32)
    nonce = os.urandom(16)
    pt = b"ZHU-512 smoke test"
    ad = b"ad"
    ct = aead_encrypt(key, nonce, pt, ad)
    assert aead_decrypt(key, nonce, ct, ad) == pt
    for bad in (bytes([ct[0] ^ 1]) + ct[1:], ct[:-1] + bytes([ct[-1] ^ 1])):
        try:
            aead_decrypt(key, nonce, bad, ad)
        except AuthenticationError:
            pass
        else:
            raise AssertionError("篡改后的密文未被拒绝")
    ct_kc = aead_encrypt_kc(key, nonce, pt, ad)
    assert len(ct_kc) == len(pt) + TAG_BYTES + KC_BYTES
    assert aead_decrypt_kc(key, nonce, ct_kc, ad) == pt
    for bad in (bytes([ct_kc[0] ^ 1]) + ct_kc[1:], ct_kc[:-1] + bytes([ct_kc[-1] ^ 1])):
        try:
            aead_decrypt_kc(key, nonce, bad, ad)
        except AuthenticationError:
            pass
        else:
            raise AssertionError("篡改后的带承诺密文未被拒绝")
    st = list(struct.unpack("<8Q", os.urandom(64)))
    assert invert(permute(st)) == st
    assert hash256(b"") == hash256(b"")
    assert xof(b"x", 48) == xof(b"x", 48)
    assert len(xof(b"x", 48)) == 48
    print("ZHU-512 selftest OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
