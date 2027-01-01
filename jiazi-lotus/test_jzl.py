#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""甲子莲 JZL-512 测试与研究脚本。

用法:
    python test_jzl.py              运行单元测试（含 KAT）
    python test_jzl.py --avalanche  运行雪崩/比特依赖统计（纯 Python，约数秒）
    python test_jzl.py --bench      运行性能基准

说明: 单元测试通过不代表算法安全；雪崩统计只是扩散性的经验检查，不是密码分析。
"""
from __future__ import annotations

import argparse
import json
import os
import random
import statistics
import struct
import sys
import time
import unittest
from pathlib import Path

import jzl

HERE = Path(__file__).resolve().parent
KAT_PATH = HERE / "kat.json"


def load_kat() -> dict:
    with open(KAT_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def _bits(data: bytes) -> int:
    return int.from_bytes(data, "little")


def _hd(a: bytes, b: bytes) -> int:
    return (_bits(a) ^ _bits(b)).bit_count()


# ---------------------------------------------------------------------------
# 单元测试：干支调度与瓣合步
# ---------------------------------------------------------------------------
class TestGanzhi(unittest.TestCase):
    def test_round_labels(self):
        names = [jzl.ganzhi_name(i) for i in range(60)]
        self.assertEqual(names[0], "甲子")
        self.assertEqual(names[1], "乙丑")
        self.assertEqual(names[59], "癸亥")
        self.assertEqual(len(set(names)), 60)
        for t in range(60):
            self.assertEqual(names[t][0], jzl.STEMS[t % 10])
            self.assertEqual(names[t][1], jzl.BRANCHES[t % 12])
        with self.assertRaises(ValueError):
            jzl.ganzhi_name(60)

    def test_schedule_shapes(self):
        self.assertEqual(len(jzl.ROTA), 10)
        self.assertEqual(len(jzl.ROTB), 10)
        self.assertTrue(all(1 <= r <= 63 for r in jzl.ROTA + jzl.ROTB))
        self.assertEqual(len(jzl.KMUL), 12)
        self.assertTrue(all(k & 1 for k in jzl.KMUL))
        self.assertEqual(len(jzl.RC), 60)
        self.assertEqual(len(set(jzl.RC)), 60)

    def test_multiplier_inverses(self):
        mod = 1 << 64
        self.assertTrue(all((k * inv) % mod == 1 for k, inv in zip(jzl.KMUL, jzl.KINV)))
        for k, inv in zip(jzl.KMUL, jzl.KINV):
            self.assertTrue((k * inv) % mod == 1)


class TestPetalFold(unittest.TestCase):
    def test_fold_unfold_all_branches(self):
        rng = random.Random(0x5A7)
        for b in range(12):
            for _ in range(20):
                a = rng.getrandbits(64)
                bb = rng.getrandbits(64)
                r = rng.randrange(1, 64)
                fa, fb = jzl.petal_fold(a, bb, r, jzl.KMUL[b])
                self.assertEqual(jzl.petal_unfold(fa, fb, r, jzl.KINV[b]), (a, bb))

    def test_fold_outputs_in_range(self):
        a, b = (1 << 64) - 1, (1 << 64) - 1
        fa, fb = jzl.petal_fold(a, b, 63, jzl.KMUL[11])
        self.assertTrue(0 <= fa <= jzl.MASK)
        self.assertTrue(0 <= fb <= jzl.MASK)


# ---------------------------------------------------------------------------
# 单元测试：置换
# ---------------------------------------------------------------------------
class TestPermutation(unittest.TestCase):
    def test_each_round_is_invertible(self):
        rng = random.Random(0x60)
        st = [rng.getrandbits(64) for _ in range(8)]
        for t in range(jzl.ROUNDS):
            self.assertEqual(jzl.round_inverse(jzl.round_forward(st, t), t), st)

    def test_inverse_random(self):
        rng = random.Random(0x5A48)
        for _ in range(40):
            st = [rng.getrandbits(64) for _ in range(8)]
            self.assertEqual(jzl.invert(jzl.permute(st)), st)
            self.assertEqual(jzl.permute(jzl.invert(st)), st)

    def test_inverse_zero_and_ff(self):
        for st in ([0] * 8, [jzl.MASK] * 8):
            self.assertEqual(jzl.invert(jzl.permute(st)), st)

    def test_permute_rejects_wrong_length(self):
        with self.assertRaises(ValueError):
            jzl.permute([0] * 7)

    def test_optimized_matches_v10_reference(self):
        # v1.1 的优化 permute()/invert() 必须与 v1.0 的逐轮参考写法逐位一致
        rng = random.Random(0xBEEF)
        for _ in range(30):
            st = [rng.getrandbits(64) for _ in range(8)]
            self.assertEqual(jzl.permute(st), jzl.permute_reference(st))
            self.assertEqual(jzl.invert(st), jzl.invert_reference(st))

    def test_zero_word_invariant_absent(self):
        # 回归测试：开发初版的瓣合步存在"奇数位字恒为零"的不变子空间。
        # 正式版要求：单个非零字经 P 后八个字全部非零；全零状态经 P 后同样全非零。
        rng = random.Random(0x2E0)
        for pos in range(8):
            st = [0] * 8
            st[pos] = rng.getrandbits(64) | 1
            out = jzl.permute(st)
            self.assertTrue(all(v != 0 for v in out), f"single nonzero word at {pos}: {out}")
        self.assertTrue(all(v != 0 for v in jzl.permute([0] * 8)))

    def test_hash_digest_words_nonzero(self):
        for msg in (b"", b"abc", bytes(range(64))):
            digest = jzl.hash256(msg)
            words = struct.unpack("<4Q", digest)
            self.assertTrue(all(w != 0 for w in words))


# ---------------------------------------------------------------------------
# 单元测试：KAT
# ---------------------------------------------------------------------------
class TestKAT(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kat = load_kat()

    def test_permutation_kat(self):
        for v in self.kat["permutation"]:
            st = list(struct.unpack("<8Q", bytes.fromhex(v["input_hex"])))
            out = jzl.permute(st)
            self.assertEqual(struct.pack("<8Q", *out).hex(), v["output_hex"], v["name"])
            self.assertEqual(
                struct.pack("<8Q", *jzl.invert(out)).hex(), v["input_hex"], v["name"] + " inverse"
            )

    def test_aead_kat(self):
        for v in self.kat["aead"]:
            key = bytes.fromhex(v["key_hex"])
            nonce = bytes.fromhex(v["nonce_hex"])
            ad = bytes.fromhex(v["ad_hex"])
            pt = bytes.fromhex(v["plaintext_hex"])
            expected = bytes.fromhex(v["ciphertext_and_tag_hex"])
            got = jzl.aead_encrypt(key, nonce, pt, ad)
            self.assertEqual(got.hex(), expected.hex(), v["name"])
            self.assertEqual(jzl.aead_decrypt(key, nonce, got, ad), pt, v["name"])

    def test_aead_kc_kat(self):
        for v in self.kat["aead_kc"]:
            key = bytes.fromhex(v["key_hex"])
            nonce = bytes.fromhex(v["nonce_hex"])
            ad = bytes.fromhex(v["ad_hex"])
            pt = bytes.fromhex(v["plaintext_hex"])
            expected = bytes.fromhex(v["ciphertext_tag_kc_hex"])
            got = jzl.aead_encrypt_kc(key, nonce, pt, ad)
            self.assertEqual(got.hex(), expected.hex(), v["name"])
            self.assertEqual(jzl.aead_decrypt_kc(key, nonce, got, ad), pt, v["name"])
            # 前 |ct|+16 字节必须与 v1.0 未承诺格式完全相同
            self.assertEqual(got[:-jzl.KC_BYTES], jzl.aead_encrypt(key, nonce, pt, ad), v["name"])

    def test_hash_kat(self):
        for v in self.kat["hash"]:
            got = jzl.hash256(bytes.fromhex(v["msg_hex"]))
            self.assertEqual(got.hex(), v["digest_hex"], v["name"])

    def test_xof_kat(self):
        for v in self.kat["xof"]:
            got = jzl.xof(bytes.fromhex(v["msg_hex"]), v["outlen"])
            self.assertEqual(got.hex(), v["output_hex"], v["name"])

    def test_parameters_recorded(self):
        p = self.kat["parameters"]
        self.assertEqual(p["rounds"], 60)
        self.assertEqual(p["round_labels"], [jzl.ganzhi_name(i) for i in range(60)])
        self.assertEqual([f"{v:016x}" for v in jzl.RC], p["rc"])
        self.assertEqual([f"{v:016x}" for v in jzl.KMUL], p["kmul"])
        self.assertEqual(list(jzl.ROTA), p["rota"])
        self.assertEqual(list(jzl.ROTB), p["rotb"])


# ---------------------------------------------------------------------------
# 单元测试：AEAD
# ---------------------------------------------------------------------------
class TestAead(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = bytes(range(32))
        cls.nonce = bytes(range(16))
        cls.ad = b"associated data"
        cls.pt = bytes(range(256)) * 2
        cls.ct = jzl.aead_encrypt(cls.key, cls.nonce, cls.pt, cls.ad)

    def test_roundtrip_lengths(self):
        rng = random.Random(20260101)
        lengths = list(range(0, 70)) + [127, 128, 129, 255, 256, 257]
        for mlen in lengths:
            for alen in (0, 1, 31, 32, 33):
                key = bytes(rng.getrandbits(8) for _ in range(32))
                nonce = bytes(rng.getrandbits(8) for _ in range(16))
                msg = bytes(rng.getrandbits(8) for _ in range(mlen))
                ad = bytes(rng.getrandbits(8) for _ in range(alen))
                ct = jzl.aead_encrypt(key, nonce, msg, ad)
                self.assertEqual(len(ct), mlen + jzl.TAG_BYTES)
                self.assertEqual(jzl.aead_decrypt(key, nonce, ct, ad), msg)

    def test_ciphertext_length_and_determinism(self):
        self.assertEqual(len(self.ct), len(self.pt) + 16)
        self.assertEqual(self.ct, jzl.aead_encrypt(self.key, self.nonce, self.pt, self.ad))

    def test_empty_message_integrity_checked(self):
        ct = jzl.aead_encrypt(self.key, self.nonce, b"", b"")
        self.assertEqual(len(ct), 16)
        self.assertEqual(jzl.aead_decrypt(self.key, self.nonce, ct, b""), b"")
        bad = bytearray(ct)
        bad[0] ^= 1
        with self.assertRaises(jzl.AuthenticationError):
            jzl.aead_decrypt(self.key, self.nonce, bytes(bad), b"")

    def test_every_ciphertext_bit_position_matters(self):
        n = len(self.ct)
        positions = sorted(set(list(range(0, n, 7)) + [0, n - 1, len(self.pt), n - 16]))
        for pos in positions:
            bad = bytearray(self.ct)
            bad[pos] ^= 0x01
            with self.assertRaises(jzl.AuthenticationError, msg=f"pos={pos}"):
                jzl.aead_decrypt(self.key, self.nonce, bytes(bad), self.ad)

    def test_tamper_ad(self):
        bad_ad = bytearray(self.ad)
        bad_ad[0] ^= 1
        with self.assertRaises(jzl.AuthenticationError):
            jzl.aead_decrypt(self.key, self.nonce, self.ct, bytes(bad_ad))
        with self.assertRaises(jzl.AuthenticationError):
            jzl.aead_decrypt(self.key, self.nonce, self.ct, self.ad + b"\x00")
        with self.assertRaises(jzl.AuthenticationError):
            jzl.aead_decrypt(self.key, self.nonce, self.ct, b"")

    def test_wrong_key_or_nonce(self):
        bad_key = bytearray(self.key)
        bad_key[0] ^= 0x80
        with self.assertRaises(jzl.AuthenticationError):
            jzl.aead_decrypt(bytes(bad_key), self.nonce, self.ct, self.ad)
        bad_nonce = bytearray(self.nonce)
        bad_nonce[-1] ^= 0x01
        with self.assertRaises(jzl.AuthenticationError):
            jzl.aead_decrypt(self.key, bytes(bad_nonce), self.ct, self.ad)

    def test_truncation_and_extension_rejected(self):
        for cut in (1, 16, len(self.ct)):
            with self.assertRaises(jzl.AuthenticationError):
                jzl.aead_decrypt(self.key, self.nonce, self.ct[: len(self.ct) - cut], self.ad)
        with self.assertRaises(jzl.AuthenticationError):
            jzl.aead_decrypt(self.key, self.nonce, self.ct + b"\x00", self.ad)
        with self.assertRaises(jzl.AuthenticationError):
            jzl.aead_decrypt(self.key, self.nonce, self.ct[:15], self.ad)

    def test_parameter_validation(self):
        with self.assertRaises(ValueError):
            jzl.aead_encrypt(self.key[:-1], self.nonce, b"x")
        with self.assertRaises(ValueError):
            jzl.aead_encrypt(self.key, self.nonce[:-1], b"x")
        with self.assertRaises(TypeError):
            jzl.aead_encrypt(self.key, self.nonce, "not bytes")

    def test_same_key_nonce_prefix_collision_expected_not_allowed(self):
        # 演示 nonce 复用风险：相同 key+nonce 下，前缀相同的两条消息产生相同密钥流前缀
        a = jzl.aead_encrypt(self.key, self.nonce, b"prefix-A", b"")
        b = jzl.aead_encrypt(self.key, self.nonce, b"prefix-B", b"")
        self.assertEqual(a[:6], b[:6])
        self.assertNotEqual(a, b)


class TestKeyCommitment(unittest.TestCase):
    """v1.1 可选包装 aead_encrypt_kc / aead_decrypt_kc 的测试。"""

    @classmethod
    def setUpClass(cls):
        cls.key = bytes(range(32))
        cls.nonce = bytes(range(16))
        cls.ad = b"kc associated data"
        cls.pt = bytes(range(100))
        cls.ct = jzl.aead_encrypt_kc(cls.key, cls.nonce, cls.pt, cls.ad)

    def test_roundtrip_lengths_and_overhead(self):
        for n in (0, 1, 15, 16, 31, 32, 33, 64, 100):
            for m in (0, 1, 7, 32):
                pt = bytes((i * 3 + n) & 0xFF for i in range(n))
                ad = bytes((i * 5 + m) & 0xFF for i in range(m))
                blob = jzl.aead_encrypt_kc(self.key, self.nonce, pt, ad)
                self.assertEqual(len(blob), n + 16 + 32)
                self.assertEqual(jzl.aead_decrypt_kc(self.key, self.nonce, blob, ad), pt)
        self.assertEqual(len(self.ct), len(self.pt) + 48)

    def test_tamper_any_field(self):
        n = len(self.ct)
        for pos in (0, 31, len(self.pt), n - 48, n - 33, n - 32, n - 16, n - 1):
            bad = bytearray(self.ct)
            bad[pos] ^= 0x01
            with self.assertRaises(jzl.AuthenticationError, msg=f"pos={pos}"):
                jzl.aead_decrypt_kc(self.key, self.nonce, bytes(bad), self.ad)

    def test_wrong_key_nonce_or_ad(self):
        bad_key = bytes([self.key[0] ^ 1]) + self.key[1:]
        bad_nonce = bytes([self.nonce[0] ^ 1]) + self.nonce[1:]
        with self.assertRaises(jzl.AuthenticationError):
            jzl.aead_decrypt_kc(bad_key, self.nonce, self.ct, self.ad)
        with self.assertRaises(jzl.AuthenticationError):
            jzl.aead_decrypt_kc(self.key, bad_nonce, self.ct, self.ad)
        with self.assertRaises(jzl.AuthenticationError):
            jzl.aead_decrypt_kc(self.key, self.nonce, self.ct, self.ad + b"\x00")
        with self.assertRaises(jzl.AuthenticationError):
            jzl.aead_decrypt_kc(self.key, self.nonce, self.ct, b"")

    def test_truncation_and_plain_v10_format_rejected(self):
        for cut in (1, 16, 32, 48, len(self.ct)):
            with self.assertRaises(jzl.AuthenticationError):
                jzl.aead_decrypt_kc(self.key, self.nonce, self.ct[:-cut], self.ad)
        with self.assertRaises(jzl.AuthenticationError):
            jzl.aead_decrypt_kc(self.key, self.nonce, self.ct + b"\x00", self.ad)
        plain = jzl.aead_encrypt(self.key, self.nonce, self.pt, self.ad)
        # v1.0 未承诺格式（少 32 字节承诺值）喂给带承诺接口必须失败
        with self.assertRaises(jzl.AuthenticationError):
            jzl.aead_decrypt_kc(self.key, self.nonce, plain, self.ad)

    def test_deterministic_and_domain_bound(self):
        again = jzl.aead_encrypt_kc(self.key, self.nonce, self.pt, self.ad)
        self.assertEqual(again, self.ct)
        other_key = bytes([self.key[0] ^ 0x80]) + self.key[1:]
        other = jzl.aead_encrypt_kc(other_key, self.nonce, self.pt, self.ad)
        self.assertNotEqual(other[-32:], self.ct[-32:])
        other_nonce = bytes([self.nonce[0] ^ 1]) + self.nonce[1:]
        other_n = jzl.aead_encrypt_kc(self.key, other_nonce, self.pt, self.ad)
        self.assertNotEqual(other_n[-32:], self.ct[-32:])
        other_p = jzl.aead_encrypt_kc(self.key, self.nonce, self.pt + b"x", self.ad)
        self.assertNotEqual(other_p[-32:], self.ct[-32:])
        # 承诺值（最后 16 字节）与认证标签（其前 16 字节）不应相同
        self.assertNotEqual(self.ct[-16:], self.ct[-32:-16])


# ---------------------------------------------------------------------------
# 单元测试：哈希 / XOF / 填充
# ---------------------------------------------------------------------------
class TestSponge(unittest.TestCase):
    def test_hash_basic(self):
        d = jzl.hash256(b"abc")
        self.assertEqual(len(d), 32)
        self.assertEqual(d, jzl.hash256(b"abc"))
        self.assertNotEqual(d, jzl.hash256(b"abd"))
        self.assertNotEqual(d, jzl.hash256(b""))
        self.assertNotEqual(d, jzl.xof(b"abc", 32))

    def test_hash_accepts_bytearray_and_memoryview(self):
        msg = b"view-test"
        self.assertEqual(jzl.hash256(msg), jzl.hash256(bytearray(msg)))
        self.assertEqual(jzl.hash256(msg), jzl.hash256(memoryview(msg)))

    def test_hash_length_boundary_messages(self):
        for n in (0, 1, 31, 32, 33, 63, 64, 65, 100):
            self.assertEqual(len(jzl.hash256(bytes(range(n)))), 32)

    def test_xof_prefix_property(self):
        msg = b"JZL-XOF prefix test"
        long = jzl.xof(msg, 200)
        for n in (0, 1, 16, 31, 32, 33, 64, 65, 128):
            self.assertEqual(long[:n], jzl.xof(msg, n))

    def test_xof_basics(self):
        self.assertEqual(jzl.xof(b"seed", 0), b"")
        self.assertEqual(len(jzl.xof(b"seed", 1)), 1)
        self.assertNotEqual(jzl.xof(b"seed-1", 32), jzl.xof(b"seed-2", 32))
        with self.assertRaises(ValueError):
            jzl.xof(b"seed", -1)
        with self.assertRaises(ValueError):
            jzl.xof(b"seed", True)

    def test_domain_separation_ivs_distinct(self):
        ivs = {jzl.IV_AEAD_A, jzl.IV_AEAD_B, jzl.IV_HASH, jzl.IV_XOF}
        self.assertEqual(len(ivs), 4)


class TestPadding(unittest.TestCase):
    def test_pad10star_lengths(self):
        for n in list(range(0, 70)) + [127, 128, 129]:
            p = jzl.pad10star(bytes([0xAA]) * n)
            self.assertEqual(len(p) % 32, 0)
            self.assertEqual(p[:n], bytes([0xAA]) * n)
            self.assertEqual(p[n], 0x80)
            self.assertTrue(all(b == 0 for b in p[n + 1:]))
            self.assertGreater(len(p), n)

    def test_pad10star_empty(self):
        self.assertEqual(jzl.pad10star(b""), b"\x80" + b"\x00" * 31)


# ---------------------------------------------------------------------------
# 雪崩 / 比特依赖统计
# ---------------------------------------------------------------------------
def avalanche_permutation(state_bytes: bytes) -> dict:
    st = list(struct.unpack("<8Q", state_bytes))
    base = struct.pack("<8Q", *jzl.permute(st))
    hds = []
    dependency = [0] * 512
    for i in range(512):
        mod = bytearray(state_bytes)
        mod[i >> 3] ^= 1 << (i & 7)
        out = struct.pack("<8Q", *jzl.permute(list(struct.unpack("<8Q", bytes(mod)))))
        diff = _bits(out) ^ _bits(base)
        hds.append(diff.bit_count())
        for j in range(512):
            dependency[j] += (diff >> j) & 1
    return {
        "samples": 512,
        "output_bits": 512,
        "hamming_distance": {"mean": statistics.mean(hds), "stdev": statistics.pstdev(hds),
                             "min": min(hds), "max": max(hds)},
        "per_output_bit_dependencies": {"mean": statistics.mean(dependency),
                                        "min": min(dependency), "max": max(dependency)},
    }


def avalanche_hash(msg: bytes) -> dict:
    base = jzl.hash256(msg)
    hds = []
    for i in range(len(msg) * 8):
        mod = bytearray(msg)
        mod[i >> 3] ^= 1 << (i & 7)
        hds.append(_hd(base, jzl.hash256(bytes(mod))))
    return {"samples": len(msg) * 8, "output_bits": 256,
            "hamming_distance": {"mean": statistics.mean(hds), "stdev": statistics.pstdev(hds),
                                 "min": min(hds), "max": max(hds)}}


def _tag_avalanche(base: bytes, make) -> dict:
    reference = jzl.aead_encrypt(*make(base))[-16:]
    hds = []
    for i in range(len(base) * 8):
        mod = bytearray(base)
        mod[i >> 3] ^= 1 << (i & 7)
        hds.append(_hd(jzl.aead_encrypt(*make(bytes(mod)))[-16:], reference))
    return {"samples": len(base) * 8, "output_bits": 128,
            "hamming_distance": {"mean": statistics.mean(hds), "stdev": statistics.pstdev(hds),
                                 "min": min(hds), "max": max(hds)}}


def avalanche_aead_tag(key: bytes, nonce: bytes, ad: bytes, pt: bytes) -> dict:
    return {
        "plaintext": _tag_avalanche(pt, lambda x: (key, nonce, x, ad)),
        "associated_data": _tag_avalanche(ad, lambda x: (key, nonce, pt, x)),
        "nonce": _tag_avalanche(nonce, lambda x: (key, x, pt, ad)),
        "key": _tag_avalanche(key, lambda x: (x, nonce, pt, ad)),
    }


def run_avalanche() -> dict:
    state = bytes(range(64))
    return {
        "permutation_state_00_to_3f": avalanche_permutation(state),
        "hash_msg_64B_00_to_3f": avalanche_hash(bytes(range(64))),
        "aead_tag": avalanche_aead_tag(
            bytes(range(32)), bytes(range(16)), b"JZL-512 associated data",
            b"Hello, JZL-512! 0123456789abcdef",
        ),
    }


# ---------------------------------------------------------------------------
# 基准
# ---------------------------------------------------------------------------
def run_bench() -> dict:
    rng = random.Random(7)
    st = [rng.getrandbits(64) for _ in range(8)]
    n = 200
    t0 = time.perf_counter()
    for _ in range(n):
        st = jzl.permute(st)
    t_perm = (time.perf_counter() - t0) / n

    key, nonce = os.urandom(32), os.urandom(16)
    aead = {}
    for size in (1024, 16384, 131072):
        msg = os.urandom(size)
        t0 = time.perf_counter()
        ct = jzl.aead_encrypt(key, nonce, msg)
        enc = time.perf_counter() - t0
        t0 = time.perf_counter()
        assert jzl.aead_decrypt(key, nonce, ct) == msg
        dec = time.perf_counter() - t0
        aead[str(size)] = {"encrypt_s": enc, "decrypt_s": dec,
                           "enc_MiB_per_s": size / enc / 2**20,
                           "dec_MiB_per_s": size / dec / 2**20}
    msg = os.urandom(65536)
    t0 = time.perf_counter()
    jzl.hash256(msg)
    h = time.perf_counter() - t0
    return {"python": sys.version.split()[0], "permute_us": t_perm * 1e6,
            "aead": aead, "hash_64KiB_s": h, "hash_MiB_per_s": 65536 / h / 2**20}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--avalanche", action="store_true")
    parser.add_argument("--avalanche-json", metavar="PATH")
    parser.add_argument("--bench", action="store_true")
    args = parser.parse_args()

    if args.avalanche or args.avalanche_json:
        res = run_avalanche()
        text = json.dumps(res, ensure_ascii=False, indent=2)
        print(text)
        if args.avalanche_json:
            Path(args.avalanche_json).write_text(text + "\n", encoding="utf-8")
        return 0

    if args.bench:
        print(json.dumps(run_bench(), ensure_ascii=False, indent=2))
        return 0

    unittest.main(argv=[sys.argv[0], "-v"])


if __name__ == "__main__":
    raise SystemExit(main())
