#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""甲子莲（JZL-512）—— 天干地支 × 莲花意象的 ARX 海绵密码套件 · 参考实现 v1.1

本文件是 JZL-512 v1.1 的权威参考实现，只使用 Python 标准库。
v1.1 在 v1.0 之上只做向后兼容的增量：
  * 置换 P 与其逆的输出逐位不变（v1.0 全部 KAT 继续成立），
    仅将 permute()/invert() 换成数学等价的优化写法，并保留
    permute_reference()/invert_reference() 对照规范；
  * 新增可选的“带密钥承诺”AEAD 包装 aead_encrypt_kc()/aead_decrypt_kc()，
    线格式为 ct || tag(16 字节) || kc(32 字节)。

文化母题 -> 算法结构
--------------------
* 天干（甲乙丙丁戊己庚辛壬癸，10 个）：编号 s = 轮号 mod 10，决定该轮的
  两种旋转量 ROTA[s]（内外合瓣）与 ROTB[s]（毗邻合瓣）。
* 地支（子丑寅卯辰巳午未申酉戌亥，12 个）：编号 b = 轮号 mod 12，决定该轮
  "瓣合"运算使用的奇数乘法常量 KMUL[b]。
* 六十甲子：轮号 t = 0..59 依次对应 甲子、乙丑、…、癸亥，共 60 轮；每轮
  注入由 SHA-256 派生的轮常量 RC[t]。s、b 的最小公倍数为 60，走满一元。
* 莲花：512 位状态视为八瓣（4 外瓣 + 4 内瓣）；每轮先做"内外合瓣"（外瓣
  与内瓣配对混合），再"环移"一格，再做"毗邻合瓣"（相邻两瓣配对混合）。
  外瓣四字为海绵速率（r=256），内瓣四字为容量（c=256）。

原语清单
--------
permute(state)                    512 位置换 P（60 轮，输入 8 个 64 位字）
invert(state)                     P 的逆置换 P^-1
permute_reference(state)          v1.0 逐轮参考写法（对照规范用）
invert_reference(state)           v1.0 逐轮逆写法（对照规范用）
petal_fold(a, b, r, k)            两字可逆"瓣合"步（正向）
petal_unfold(a, b, r, kinv)       两字"瓣合"步的逆
round_forward(x, t) / round_inverse(x, t)   第 t 轮（甲子标签 t）的正/反轮
aead_encrypt(k, n, m, ad)         JZL-AEAD-256：返回 ct || tag(16 字节)
aead_decrypt(k, n, ct||tag, ad)   认证解密；失败抛 AuthenticationError
aead_encrypt_kc(k, n, m, ad)      v1.1 可选：返回 ct || tag(16) || kc(32 字节)
aead_decrypt_kc(k, n, ct||tag||kc, ad)  v1.1 可选：先验承诺再认证解密
hash256(msg)                      JZL-HASH-256：32 字节摘要
xof(msg, outlen)                  JZL-XOF：任意长度输出

记号与约定
----------
* 字 w 为 64 位无符号整数，所有加法均为模 2^64 加法（代码中 & MASK）。
* ROTL(x, r) / ROTR(x, r) 为 64 位循环左/右移。
* 字 <-> 字节：小端序（little-endian），字节 b[0] 是字的最低字节。
* 状态 S = (x0,...,x7)；外瓣 x0..x3 为速率，内瓣 x4..x7 为容量。

注意：本算法是受中国传统文化启发的原创研究型设计，未经第三方密码分析，
不能仅凭文化母题或雪崩统计认为它安全。详见 SPEC.md 第 8 节。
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
STATE_WORDS = 8         # 8 x 64 = 512 位状态（八瓣）

ROUNDS = 60             # 六十甲子，一元 60 轮
STEMS = "甲乙丙丁戊己庚辛壬癸"
BRANCHES = "子丑寅卯辰巳午未申酉戌亥"

# 域分离用的 64 位 IV 常量（ASCII "JZL-..."）
IV_AEAD_A = 0x4A5A4C2D41454144   # "JZL-AEAD"
IV_AEAD_B = 0x4A5A4C2D4D4F4445   # "JZL-MODE"
IV_HASH = 0x4A5A4C2D48415348     # "JZL-HASH"
IV_XOF = 0x4A5A4C2D584F4631      # "JZL-XOF1"


# ---------------------------------------------------------------------------
# 常量派生（Nothing-up-my-sleeve：SHA-256 域标签 + 序号）
# ---------------------------------------------------------------------------
def _derive_const(domain: bytes, index: int) -> int:
    """BE64( SHA-256(domain || index)[0:8] )，index 为单字节。"""
    digest = hashlib.sha256(domain + bytes([index])).digest()
    return int.from_bytes(digest[:8], "big")


# 天干 -> 两套旋转量（1..63；天干只决定"转多少"，不提供随机性）
ROTA = tuple(1 + _derive_const(b"JZL-ROTA", i) % 63 for i in range(10))
ROTB = tuple(1 + _derive_const(b"JZL-ROTB", i) % 63 for i in range(10))

# 地支 -> 12 个奇数乘法常量及其模 2^64 逆元
KMUL = tuple(_derive_const(b"JZL-BRANCH-MUL", i) | 1 for i in range(12))
KINV = tuple(pow(k, -1, 1 << 64) for k in KMUL)

# 六十甲子 -> 60 个轮常量；轮 t 的干支名为 STEMS[t % 10] + BRANCHES[t % 12]
RC = tuple(_derive_const(b"JZL-JIAZI-RC", i) for i in range(ROUNDS))

# 预计算轮调度：(RA, RB, 乘法常量, RC)。逆置换用 KINV 并倒序。
_SCHEDULE = tuple((ROTA[t % 10], ROTB[t % 10], KMUL[t % 12], RC[t]) for t in range(ROUNDS))
_INV_SCHEDULE = tuple(
    (ROTA[t % 10], ROTB[t % 10], KINV[t % 12], RC[t]) for t in range(ROUNDS - 1, -1, -1)
)


def ganzhi_name(t: int) -> str:
    """轮标签 t (0..59) 的干支名，例如 t=0 -> 甲子，t=59 -> 癸亥。"""
    if not 0 <= t < ROUNDS:
        raise ValueError("轮号必须在 0..59")
    return STEMS[t % 10] + BRANCHES[t % 12]


# ---------------------------------------------------------------------------
# 基本运算
# ---------------------------------------------------------------------------
def rotl(x: int, r: int) -> int:
    """64 位循环左移。"""
    return ((x << r) | (x >> (64 - r))) & MASK


def rotr(x: int, r: int) -> int:
    """64 位循环右移。"""
    return ((x >> r) | (x << (64 - r))) & MASK


def petal_fold(a: int, b: int, r: int, k: int) -> tuple[int, int]:
    """瓣合步（可在任意两瓣上并行使用）：对两个字做可逆混合。

        a <- a + b
        b <- ROTL(b ^ a, r)
        b <- b * k            （模 2^64，k 必须为奇数）
        a <- a + b
        b <- b ^ ROTL(a, 64 - r)   # 回锋反馈：让单瓣非零也能扩散到两瓣
    返回 (a, b)。逆运算为 petal_unfold()。

    回锋步是 v1.0 正式设计的一部分：没有它时，M(0, b) = (b, 0) 只会把非零
    "搬"到 a 位，配合环移与配对会留下"奇数位字恒为零"的不变子空间（该问题
    在开发期 KAT 自检中被发现并修正，见 SPEC.md 第 5.1 节）。
    """
    a = (a + b) & MASK
    b = rotl(b ^ a, r)
    b = (b * k) & MASK
    a = (a + b) & MASK
    b = b ^ rotl(a, 64 - r)
    return a, b


def petal_unfold(a: int, b: int, r: int, kinv: int) -> tuple[int, int]:
    """petal_fold(a, b, r, k) 的逆，kinv = k^{-1} mod 2^64。"""
    b = b ^ rotl(a, 64 - r)
    a = (a - b) & MASK
    b = (b * kinv) & MASK
    b = rotr(b, r) ^ a
    a = (a - b) & MASK
    return a, b


# ---------------------------------------------------------------------------
# 轮函数：一轮甲子 = 轮常量 + 内外合瓣 + 环移 + 毗邻合瓣
# ---------------------------------------------------------------------------
def round_forward(x, t: int) -> list[int]:
    """第 t 轮（t = 0..59，对应干支名 ganzhi_name(t)）。"""
    s, b = t % 10, t % 12
    ra, rb, k = ROTA[s], ROTB[s], KMUL[b]
    x = list(x)

    # 1) 注入该轮甲子的轮常量
    x[0] ^= RC[t]
    # 2) 内外合瓣：外瓣 xi 与内瓣 x(i+4) 配对（i=0..3）
    for i in range(4):
        x[i], x[i + 4] = petal_fold(x[i], x[i + 4], ra, k)
    # 3) 环移：八瓣序号轮转一格，让下一轮配对关系改变
    x = x[1:] + x[:1]
    # 4) 毗邻合瓣：相邻两瓣配对 (0,1),(2,3),(4,5),(6,7)
    for i in range(4):
        j = 2 * i
        x[j], x[j + 1] = petal_fold(x[j], x[j + 1], rb, k)

    return x


def round_inverse(x, t: int) -> list[int]:
    """round_forward(x, t) 的逆。"""
    s, b = t % 10, t % 12
    ra, rb, kinv = ROTA[s], ROTB[s], KINV[b]
    x = list(x)

    # 逆 4) 毗邻合瓣
    for i in range(4):
        j = 2 * i
        x[j], x[j + 1] = petal_unfold(x[j], x[j + 1], rb, kinv)
    # 逆 3) 环移
    x = x[-1:] + x[:-1]
    # 逆 2) 内外合瓣
    for i in range(4):
        x[i], x[i + 4] = petal_unfold(x[i], x[i + 4], ra, kinv)
    # 逆 1) 轮常量
    x[0] ^= RC[t]

    return x


# ---------------------------------------------------------------------------
# 置换 P 及其逆
# ---------------------------------------------------------------------------
def permute(state) -> list[int]:
    """JZL-512 置换 P（v1.1 等价优化实现，输出与 permute_reference() 逐位相同）。

    把 petal_fold 内联展开进 60 轮循环：每轮 轮常量 → 内外合瓣 → 环移 → 毗邻合瓣。
    """
    if len(state) != STATE_WORDS:
        raise ValueError("permute() 需要 8 个 64 位字")
    x = list(state)
    m = MASK
    for ra, rb, k, rc in _SCHEDULE:
        x[0] ^= rc
        # 内外合瓣：(0,4) (1,5) (2,6) (3,7)
        for i in range(4):
            a = x[i]
            b = x[i + 4]
            a = (a + b) & m
            t = b ^ a
            b = ((((t << ra) | (t >> (64 - ra))) & m) * k) & m
            a = (a + b) & m
            x[i] = a
            x[i + 4] = b ^ (((a << (64 - ra)) | (a >> ra)) & m)
        # 环移一格
        x = x[1:] + x[:1]
        # 毗邻合瓣：(0,1) (2,3) (4,5) (6,7)
        for i in range(0, 8, 2):
            a = x[i]
            b = x[i + 1]
            a = (a + b) & m
            t = b ^ a
            b = ((((t << rb) | (t >> (64 - rb))) & m) * k) & m
            a = (a + b) & m
            x[i] = a
            x[i + 1] = b ^ (((a << (64 - rb)) | (a >> rb)) & m)
    return x


def permute_reference(state) -> list[int]:
    """v1.0 的直接写法：逐轮调用 round_forward()，用于和 SPEC 第 5 节逐行对照。"""
    if len(state) != STATE_WORDS:
        raise ValueError("permute() 需要 8 个 64 位字")
    x = list(state)
    for t in range(ROUNDS):
        x = round_forward(x, t)
    return x


def invert(state) -> list[int]:
    """P 的逆（v1.1 等价优化实现，输出与 invert_reference() 逐位相同）。"""
    if len(state) != STATE_WORDS:
        raise ValueError("invert() 需要 8 个 64 位字")
    x = list(state)
    m = MASK
    for ra, rb, kinv, rc in _INV_SCHEDULE:
        # 逆毗邻合瓣
        for i in range(0, 8, 2):
            a = x[i]
            b = x[i + 1]
            b = b ^ (((a << (64 - rb)) | (a >> rb)) & m)
            a = (a - b) & m
            b = (b * kinv) & m
            b = (((b >> rb) | (b << (64 - rb))) & m) ^ a
            a = (a - b) & m
            x[i] = a
            x[i + 1] = b
        # 逆环移
        x = x[-1:] + x[:-1]
        # 逆内外合瓣
        for i in range(4):
            a = x[i]
            b = x[i + 4]
            b = b ^ (((a << (64 - ra)) | (a >> ra)) & m)
            a = (a - b) & m
            b = (b * kinv) & m
            b = (((b >> ra) | (b << (64 - ra))) & m) ^ a
            a = (a - b) & m
            x[i] = a
            x[i + 4] = b
        x[0] ^= rc
    return x


def invert_reference(state) -> list[int]:
    """v1.0 的直接写法：逐轮调用 round_inverse()。"""
    if len(state) != STATE_WORDS:
        raise ValueError("invert() 需要 8 个 64 位字")
    x = list(state)
    for t in range(ROUNDS - 1, -1, -1):
        x = round_inverse(x, t)
    return x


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
# JZL-AEAD-256（海绵双工模式，结构同 ZHU-512；使用 JZL 自身置换与域分离 IV）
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
    # 初始状态：IV_A || N0 || N1 || K0 || K1 || K2 || K3 || IV_B
    state = permute([IV_AEAD_A, nw[0], nw[1], kw[0], kw[1], kw[2], kw[3], IV_AEAD_B])
    # 将密钥异或进内瓣（容量）
    state[4] ^= kw[0]
    state[5] ^= kw[1]
    state[6] ^= kw[2]
    state[7] ^= kw[3]
    return state


def _absorb_ad(state: list[int], ad: bytes) -> list[int]:
    if ad:
        padded = pad10star(ad)
        for off in range(0, len(padded), RATE_BYTES):
            w = struct.unpack("<4Q", padded[off:off + RATE_BYTES])
            state[0] ^= w[0]
            state[1] ^= w[1]
            state[2] ^= w[2]
            state[3] ^= w[3]
            state = permute(state)
    state[7] ^= 0x1        # AD 阶段结束的域分离标志
    return state


def _duplex_encrypt(state: list[int], pt: bytes) -> tuple[bytes, list[int]]:
    padded = pad10star(pt)
    total = len(pt)
    out = bytearray()

    for off in range(0, len(padded), RATE_BYTES):
        take = max(0, min(RATE_BYTES, total - off))
        block = padded[off:off + RATE_BYTES]
        sb = struct.pack("<4Q", state[0], state[1], state[2], state[3])
        cb = bytes(x ^ y for x, y in zip(sb, block))       # 外瓣密钥流 XOR 明文块
        state[0], state[1], state[2], state[3] = struct.unpack("<4Q", cb)
        out += cb[:take]                                    # 填充字节不输出
        state = permute(state)

    return bytes(out), state


def _duplex_decrypt(state: list[int], ct: bytes) -> tuple[bytes, list[int]]:
    total = len(ct)
    padded_len = (total // RATE_BYTES + 1) * RATE_BYTES
    pad_block = b"\x80" + b"\x00" * (RATE_BYTES - 1)
    out = bytearray()

    for off in range(0, padded_len, RATE_BYTES):
        take = max(0, min(RATE_BYTES, total - off))
        rb = struct.pack("<4Q", state[0], state[1], state[2], state[3])

        if take == RATE_BYTES:
            cw = ct[off:off + RATE_BYTES]
            out += bytes(x ^ y for x, y in zip(rb, cw))
            state[0], state[1], state[2], state[3] = struct.unpack("<4Q", cw)
        else:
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
    # 标签取内瓣（容量）前 128 位 x4,x5，小端序
    return struct.pack("<2Q", state[4], state[5])


def aead_encrypt(key, nonce, plaintext, associated_data=b"") -> bytes:
    """JZL-AEAD-256 加密。返回 ciphertext || tag（16 字节）。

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
    """JZL-AEAD-256 认证解密。ciphertext 为 encrypt() 的完整输出（ct || tag）。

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
_KC_SUBKEY_LABEL = b"JZL-512-KC-SUBKEY-v1"
_KC_LABEL = b"JZL-512-KC-v1\x00"


def _kc_subkey(key: bytes) -> bytes:
    """承诺专用子密钥 Kc = HMAC-SHA-256(K, "JZL-512-KC-SUBKEY-v1")。"""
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
    """v1.1 可选包装：先校验密钥承诺值，再走基础认证解密。任何失败抛 AuthenticationError。"""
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
# JZL-HASH-256 与 JZL-XOF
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
    """JZL-HASH-256：返回 32 字节摘要。"""
    data = _as_bytes(msg, "msg")
    state = _sponge_absorb(_sponge_init(IV_HASH), data)
    return struct.pack("<4Q", state[0], state[1], state[2], state[3])


def xof(msg, outlen: int) -> bytes:
    """JZL-XOF：对 msg 产出 outlen 字节（outlen 可为 0）。"""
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
    parser = argparse.ArgumentParser(prog="jzl.py", description="甲子莲 JZL-512 参考实现 v1.1")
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

    p_hash = sub.add_parser("hash", help="JZL-HASH-256，输入十六进制")
    p_hash.add_argument("--msg", type=_hexarg, required=True)

    p_xof = sub.add_parser("xof", help="JZL-XOF，输入十六进制与输出字节数")
    p_xof.add_argument("--msg", type=_hexarg, required=True)
    p_xof.add_argument("--len", type=int, required=True, dest="outlen")

    p_perm = sub.add_parser("perm", help="对 64 字节状态施加 P（或 --inv 施加 P^-1）")
    p_perm.add_argument("--in", type=_hexarg, required=True, dest="inp")
    p_perm.add_argument("--inv", action="store_true")

    sub.add_parser("rounds", help="打印 60 轮干支标签与常量")
    sub.add_parser("selftest", help="运行内建冒烟自检")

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
        elif args.cmd == "rounds":
            for t in range(ROUNDS):
                print(f"{t:2d} {ganzhi_name(t)}  RC={RC[t]:016x}  s={t % 10} b={t % 12}  "
                      f"ROTA={ROTA[t % 10]} ROTB={ROTB[t % 10]} KMUL={KMUL[t % 12]:016x}")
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
    pt = b"JZL-512 smoke test"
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
    assert permute(invert(st)) == st
    assert hash256(b"") == hash256(b"")
    assert xof(b"x", 48) == xof(b"x", 48)
    assert len(xof(b"x", 48)) == 48
    assert ganzhi_name(0) == "甲子" and ganzhi_name(59) == "癸亥"
    print("JZL-512 selftest OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
