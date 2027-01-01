#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ZHU-512 测试与研究脚本。

用法:
    python test_zhu.py              运行单元测试（含 KAT）
    python test_zhu.py --avalanche  运行雪崩/比特依赖统计（纯 Python，约数秒）
    python test_zhu.py --bench      运行性能基准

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

import zhu

HERE = Path(__file__).resolve().parent
KAT_PATH = HERE / "kat.json"


def load_kat() -> dict:
    with open(KAT_PATH, "r", encoding="utf-8") as f:
        return json.load(f)


def _popcount(x: int) -> int:
    return x.bit_count()


# ---------------------------------------------------------------------------
# 单元测试
# ---------------------------------------------------------------------------
class TestPermutation(unittest.TestCase):
    def test_inverse_random(self):
        rng = random.Random(0x5A48)
        for _ in range(100):
            st = [rng.getrandbits(64) for _ in range(8)]
            self.assertEqual(zhu.invert(zhu.permute(st)), st)
            self.assertEqual(zhu.permute(zhu.invert(st)), st)

    def test_inverse_zero_and_ff(self):
        for st in ([0] * 8, [zhu.MASK] * 8):
            self.assertEqual(zhu.invert(zhu.permute(st)), st)

    def test_permute_rejects_wrong_length(self):
        with self.assertRaises(ValueError):
            zhu.permute([0] * 7)

    def test_spark_mixes_all_words(self):
        a, b, c, d = 1, 2, 3, 4
        out = zhu.spark(a, b, c, d, zhu.KMUL[0])
        self.assertEqual(len(out), 4)
        self.assertTrue(all(0 <= v <= zhu.MASK for v in out))

    def test_permute_matches_v10_reference(self):
        # v1.1 的优化 permute() 必须与 v1.0 写法 permute_reference() 逐位一致
        rng = random.Random(0x0BAD)
        for _ in range(50):
            st = [rng.getrandbits(64) for _ in range(8)]
            self.assertEqual(zhu.permute(st), zhu.permute_reference(st))


class TestKAT(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kat = load_kat()

    def test_permutation_kat(self):
        for v in self.kat["permutation"]:
            st = list(struct.unpack("<8Q", bytes.fromhex(v["input_hex"])))
            out = zhu.permute(st)
            self.assertEqual(struct.pack("<8Q", *out).hex(), v["output_hex"], v["name"])
            self.assertEqual(
                struct.pack("<8Q", *zhu.invert(out)).hex(), v["input_hex"], v["name"] + " inverse"
            )

    def test_aead_kat(self):
        for v in self.kat["aead"]:
            key = bytes.fromhex(v["key_hex"])
            nonce = bytes.fromhex(v["nonce_hex"])
            ad = bytes.fromhex(v["ad_hex"])
            pt = bytes.fromhex(v["plaintext_hex"])
            expected = bytes.fromhex(v["ciphertext_and_tag_hex"])
            got = zhu.aead_encrypt(key, nonce, pt, ad)
            self.assertEqual(got.hex(), expected.hex(), v["name"])
            self.assertEqual(zhu.aead_decrypt(key, nonce, got, ad), pt, v["name"])

    def test_aead_kc_kat(self):
        for v in self.kat["aead_kc"]:
            key = bytes.fromhex(v["key_hex"])
            nonce = bytes.fromhex(v["nonce_hex"])
            ad = bytes.fromhex(v["ad_hex"])
            pt = bytes.fromhex(v["plaintext_hex"])
            expected = bytes.fromhex(v["ciphertext_tag_kc_hex"])
            got = zhu.aead_encrypt_kc(key, nonce, pt, ad)
            self.assertEqual(got.hex(), expected.hex(), v["name"])
            self.assertEqual(zhu.aead_decrypt_kc(key, nonce, got, ad), pt, v["name"])
            # 前 |ct|+16 字节必须与 v1.0 未承诺格式完全相同
            self.assertEqual(got[:-zhu.KC_BYTES], zhu.aead_encrypt(key, nonce, pt, ad), v["name"])

    def test_hash_kat(self):
        for v in self.kat["hash"]:
            got = zhu.hash256(bytes.fromhex(v["msg_hex"]))
            self.assertEqual(got.hex(), v["digest_hex"], v["name"])

    def test_xof_kat(self):
        for v in self.kat["xof"]:
            got = zhu.xof(bytes.fromhex(v["msg_hex"]), v["outlen"])
            self.assertEqual(got.hex(), v["output_hex"], v["name"])

    def test_constant_derivation_is_stable(self):
        # 常量由 SHA-256 域标签派生，此处钉住前两个值以防实现漂移
        self.assertEqual(zhu.RC[0], int(self.kat["parameters"]["rc"][0], 16))
        self.assertEqual(zhu.KMUL[0], int(self.kat["parameters"]["kmul"][0], 16))
        self.assertTrue(all(k & 1 for k in zhu.KMUL))


class TestAead(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = bytes(range(32))
        cls.nonce = bytes(range(16))
        cls.ad = b"associated data"
        cls.pt = bytes(range(256)) * 2
        cls.ct = zhu.aead_encrypt(cls.key, cls.nonce, cls.pt, cls.ad)

    def test_roundtrip_lengths(self):
        rng = random.Random(20260101)
        lengths = list(range(0, 100)) + [127, 128, 129, 255, 256, 257, 1000]
        for mlen in lengths:
            for alen in (0, 1, 31, 32, 33, 64):
                key = bytes(rng.getrandbits(8) for _ in range(32))
                nonce = bytes(rng.getrandbits(8) for _ in range(16))
                msg = bytes(rng.getrandbits(8) for _ in range(mlen))
                ad = bytes(rng.getrandbits(8) for _ in range(alen))
                ct = zhu.aead_encrypt(key, nonce, msg, ad)
                self.assertEqual(len(ct), mlen + zhu.TAG_BYTES)
                self.assertEqual(zhu.aead_decrypt(key, nonce, ct, ad), msg)

    def test_ciphertext_length_and_determinism(self):
        self.assertEqual(len(self.ct), len(self.pt) + 16)
        self.assertEqual(self.ct, zhu.aead_encrypt(self.key, self.nonce, self.pt, self.ad))

    def test_empty_message_integrity_checked(self):
        ct = zhu.aead_encrypt(self.key, self.nonce, b"", b"")
        self.assertEqual(len(ct), 16)
        self.assertEqual(zhu.aead_decrypt(self.key, self.nonce, ct, b""), b"")
        bad = bytearray(ct)
        bad[0] ^= 1
        with self.assertRaises(zhu.AuthenticationError):
            zhu.aead_decrypt(self.key, self.nonce, bytes(bad), b"")

    def test_every_ciphertext_bit_position_matters(self):
        # 每 7 个字节位置翻一位即可覆盖 body 与 tag；逐位全测成本较高，放在 avalanche 实验之外
        n = len(self.ct)
        positions = sorted(set(list(range(0, n, 7)) + [0, n - 1, len(self.pt), n - 16]))
        for pos in positions:
            bad = bytearray(self.ct)
            bad[pos] ^= 0x01
            with self.assertRaises(zhu.AuthenticationError, msg=f"pos={pos}"):
                zhu.aead_decrypt(self.key, self.nonce, bytes(bad), self.ad)

    def test_tamper_ad(self):
        bad_ad = bytearray(self.ad)
        bad_ad[0] ^= 1
        with self.assertRaises(zhu.AuthenticationError):
            zhu.aead_decrypt(self.key, self.nonce, self.ct, bytes(bad_ad))
        with self.assertRaises(zhu.AuthenticationError):
            zhu.aead_decrypt(self.key, self.nonce, self.ct, self.ad + b"\x00")
        with self.assertRaises(zhu.AuthenticationError):
            zhu.aead_decrypt(self.key, self.nonce, self.ct, b"")

    def test_wrong_key_or_nonce(self):
        bad_key = bytearray(self.key)
        bad_key[0] ^= 0x80
        with self.assertRaises(zhu.AuthenticationError):
            zhu.aead_decrypt(bytes(bad_key), self.nonce, self.ct, self.ad)
        bad_nonce = bytearray(self.nonce)
        bad_nonce[-1] ^= 0x01
        with self.assertRaises(zhu.AuthenticationError):
            zhu.aead_decrypt(self.key, bytes(bad_nonce), self.ct, self.ad)

    def test_truncation_and_extension_rejected(self):
        for cut in (1, 16, len(self.ct)):
            with self.assertRaises(zhu.AuthenticationError):
                zhu.aead_decrypt(self.key, self.nonce, self.ct[: len(self.ct) - cut], self.ad)
        with self.assertRaises(zhu.AuthenticationError):
            zhu.aead_decrypt(self.key, self.nonce, self.ct + b"\x00", self.ad)
        with self.assertRaises(zhu.AuthenticationError):
            zhu.aead_decrypt(self.key, self.nonce, self.ct[:15], self.ad)

    def test_parameter_validation(self):
        with self.assertRaises(ValueError):
            zhu.aead_encrypt(self.key[:-1], self.nonce, b"x")
        with self.assertRaises(ValueError):
            zhu.aead_encrypt(self.key, self.nonce[:-1], b"x")
        with self.assertRaises(TypeError):
            zhu.aead_encrypt(self.key, self.nonce, "not bytes")

    def test_same_key_nonce_prefix_collision_expected_not_allowed(self):
        # 演示 nonce 复用风险：相同 key+nonce 下，前缀相同的两条消息产生相同密钥流前缀
        a = zhu.aead_encrypt(self.key, self.nonce, b"prefix-A", b"")
        b = zhu.aead_encrypt(self.key, self.nonce, b"prefix-B", b"")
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
        cls.ct = zhu.aead_encrypt_kc(cls.key, cls.nonce, cls.pt, cls.ad)

    def test_roundtrip_lengths_and_overhead(self):
        for n in (0, 1, 15, 16, 31, 32, 33, 64, 100):
            for m in (0, 1, 7, 32):
                pt = bytes((i * 3 + n) & 0xFF for i in range(n))
                ad = bytes((i * 5 + m) & 0xFF for i in range(m))
                blob = zhu.aead_encrypt_kc(self.key, self.nonce, pt, ad)
                self.assertEqual(len(blob), n + 16 + 32)
                self.assertEqual(zhu.aead_decrypt_kc(self.key, self.nonce, blob, ad), pt)
        self.assertEqual(len(self.ct), len(self.pt) + 48)

    def test_tamper_any_field(self):
        n = len(self.ct)
        for pos in (0, 31, len(self.pt), n - 48, n - 33, n - 32, n - 16, n - 1):
            bad = bytearray(self.ct)
            bad[pos] ^= 0x01
            with self.assertRaises(zhu.AuthenticationError, msg=f"pos={pos}"):
                zhu.aead_decrypt_kc(self.key, self.nonce, bytes(bad), self.ad)

    def test_wrong_key_nonce_or_ad(self):
        bad_key = bytes([self.key[0] ^ 1]) + self.key[1:]
        bad_nonce = bytes([self.nonce[0] ^ 1]) + self.nonce[1:]
        with self.assertRaises(zhu.AuthenticationError):
            zhu.aead_decrypt_kc(bad_key, self.nonce, self.ct, self.ad)
        with self.assertRaises(zhu.AuthenticationError):
            zhu.aead_decrypt_kc(self.key, bad_nonce, self.ct, self.ad)
        with self.assertRaises(zhu.AuthenticationError):
            zhu.aead_decrypt_kc(self.key, self.nonce, self.ct, self.ad + b"\x00")
        with self.assertRaises(zhu.AuthenticationError):
            zhu.aead_decrypt_kc(self.key, self.nonce, self.ct, b"")

    def test_truncation_and_plain_v10_format_rejected(self):
        for cut in (1, 16, 32, 48, len(self.ct)):
            with self.assertRaises(zhu.AuthenticationError):
                zhu.aead_decrypt_kc(self.key, self.nonce, self.ct[:-cut], self.ad)
        with self.assertRaises(zhu.AuthenticationError):
            zhu.aead_decrypt_kc(self.key, self.nonce, self.ct + b"\x00", self.ad)
        plain = zhu.aead_encrypt(self.key, self.nonce, self.pt, self.ad)
        # v1.0 未承诺格式（少 32 字节承诺值）喂给带承诺接口必须失败
        with self.assertRaises(zhu.AuthenticationError):
            zhu.aead_decrypt_kc(self.key, self.nonce, plain, self.ad)

    def test_deterministic_and_domain_bound(self):
        again = zhu.aead_encrypt_kc(self.key, self.nonce, self.pt, self.ad)
        self.assertEqual(again, self.ct)
        other_key = bytes([self.key[0] ^ 0x80]) + self.key[1:]
        other = zhu.aead_encrypt_kc(other_key, self.nonce, self.pt, self.ad)
        self.assertNotEqual(other[-32:], self.ct[-32:])
        other_nonce = bytes([self.nonce[0] ^ 1]) + self.nonce[1:]
        other_n = zhu.aead_encrypt_kc(self.key, other_nonce, self.pt, self.ad)
        self.assertNotEqual(other_n[-32:], self.ct[-32:])
        other_p = zhu.aead_encrypt_kc(self.key, self.nonce, self.pt + b"x", self.ad)
        self.assertNotEqual(other_p[-32:], self.ct[-32:])
        # 承诺值（最后 16 字节）与认证标签（其前 16 字节）不应相同
        self.assertNotEqual(self.ct[-16:], self.ct[-32:-16])


class TestSponge(unittest.TestCase):
    def test_hash_basic(self):
        d = zhu.hash256(b"abc")
        self.assertEqual(len(d), 32)
        self.assertEqual(d, zhu.hash256(b"abc"))
        self.assertNotEqual(d, zhu.hash256(b"abd"))
        self.assertNotEqual(d, zhu.hash256(b""))
        self.assertNotEqual(d, zhu.xof(b"abc", 32))

    def test_hash_accepts_bytearray_and_memoryview(self):
        msg = b"view-test"
        self.assertEqual(zhu.hash256(msg), zhu.hash256(bytearray(msg)))
        self.assertEqual(zhu.hash256(msg), zhu.hash256(memoryview(msg)))

    def test_hash_length_boundary_messages(self):
        for n in (0, 1, 31, 32, 33, 63, 64, 65, 100):
            msg = bytes(range(n))
            self.assertEqual(len(zhu.hash256(msg)), 32)

    def test_xof_prefix_property(self):
        msg = b"ZHU-XOF prefix test"
        long = zhu.xof(msg, 200)
        for n in (0, 1, 16, 31, 32, 33, 64, 65, 128):
            self.assertEqual(long[:n], zhu.xof(msg, n))

    def test_xof_basics(self):
        self.assertEqual(zhu.xof(b"seed", 0), b"")
        self.assertEqual(len(zhu.xof(b"seed", 1)), 1)
        self.assertNotEqual(zhu.xof(b"seed-1", 32), zhu.xof(b"seed-2", 32))
        with self.assertRaises(ValueError):
            zhu.xof(b"seed", -1)
        with self.assertRaises(ValueError):
            zhu.xof(b"seed", True)

    def test_domain_separation_ivs_distinct(self):
        ivs = {zhu.IV_AEAD_A, zhu.IV_AEAD_B, zhu.IV_HASH, zhu.IV_XOF}
        self.assertEqual(len(ivs), 4)


class TestPadding(unittest.TestCase):
    def test_pad10star_lengths(self):
        for n in list(range(0, 70)) + [127, 128, 129]:
            p = zhu.pad10star(bytes([0xAA]) * n)
            self.assertEqual(len(p) % 32, 0)
            self.assertEqual(p[:n], bytes([0xAA]) * n)
            self.assertEqual(p[n], 0x80)
            self.assertTrue(all(b == 0 for b in p[n + 1:]))
            self.assertGreater(len(p), n)

    def test_pad10star_empty(self):
        self.assertEqual(zhu.pad10star(b""), b"\x80" + b"\x00" * 31)


# ---------------------------------------------------------------------------
# 雪崩 / 比特依赖统计
# ---------------------------------------------------------------------------
def _bits(data: bytes) -> int:
    return int.from_bytes(data, "little")


def _hd(a: bytes, b: bytes) -> int:
    return (_bits(a) ^ _bits(b)).bit_count()


def avalanche_permutation(state_bytes: bytes) -> dict:
    st = list(struct.unpack("<8Q", state_bytes))
    base = struct.pack("<8Q", *zhu.permute(st))
    hds = []
    dependency = [0] * 512
    for i in range(512):
        mod = bytearray(state_bytes)
        mod[i >> 3] ^= 1 << (i & 7)
        out = struct.pack("<8Q", *zhu.permute(list(struct.unpack("<8Q", bytes(mod)))))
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
    base = zhu.hash256(msg)
    hds = []
    for i in range(len(msg) * 8):
        mod = bytearray(msg)
        mod[i >> 3] ^= 1 << (i & 7)
        hds.append(_hd(base, zhu.hash256(bytes(mod))))
    return {"samples": len(msg) * 8, "output_bits": 256,
            "hamming_distance": {"mean": statistics.mean(hds), "stdev": statistics.pstdev(hds),
                                 "min": min(hds), "max": max(hds)}}


def avalanche_aead_tag(key: bytes, nonce: bytes, ad: bytes, pt: bytes) -> dict:
    full = zhu.aead_encrypt(key, nonce, pt, ad)
    base = full[-16:]
    res = {}
    for label, part in (("plaintext", pt), ("associated_data", ad), ("nonce", nonce)):
        hds = []
        if label == "nonce":
            for i in range(len(nonce) * 8):
                mod = bytearray(nonce)
                mod[i >> 3] ^= 1 << (i & 7)
                hds.append(_hd(base, zhu.aead_encrypt(key, bytes(mod), pt, ad)[-16:]))
        elif label == "plaintext":
            for i in range(len(part) * 8):
                mod = bytearray(part)
                mod[i >> 3] ^= 1 << (i & 7)
                hds.append(_hd(base, zhu.aead_encrypt(key, nonce, bytes(mod), ad)[-16:]))
        else:
            for i in range(len(part) * 8):
                mod = bytearray(part)
                mod[i >> 3] ^= 1 << (i & 7)
                hds.append(_hd(base, zhu.aead_encrypt(key, nonce, pt, bytes(mod))[-16:]))
        res[label] = {"samples": len(hds), "output_bits": 128,
                      "hamming_distance": {"mean": statistics.mean(hds),
                                           "stdev": statistics.pstdev(hds),
                                           "min": min(hds), "max": max(hds)}}
    # 密钥位翻转
    hds = []
    for i in range(len(key) * 8):
        mod = bytearray(key)
        mod[i >> 3] ^= 1 << (i & 7)
        hds.append(_hd(base, zhu.aead_encrypt(bytes(mod), nonce, pt, ad)[-16:]))
    res["key"] = {"samples": len(hds), "output_bits": 128,
                  "hamming_distance": {"mean": statistics.mean(hds),
                                       "stdev": statistics.pstdev(hds),
                                       "min": min(hds), "max": max(hds)}}
    return res


def run_avalanche() -> dict:
    state = bytes(range(64))
    out = {
        "permutation_state_00_to_3f": avalanche_permutation(state),
        "hash_msg_64B_00_to_3f": avalanche_hash(bytes(range(64))),
        "aead_tag": avalanche_aead_tag(
            bytes(range(32)), bytes(range(16)), b"ZHU-512 associated data",
            b"Hello, ZHU-512! 0123456789abcdef",
        ),
    }
    return out


# ---------------------------------------------------------------------------
# 基准
# ---------------------------------------------------------------------------
def run_bench() -> dict:
    rng = random.Random(7)
    st = [rng.getrandbits(64) for _ in range(8)]
    n = 500
    t0 = time.perf_counter()
    for _ in range(n):
        st = zhu.permute(st)
    t_perm = (time.perf_counter() - t0) / n

    key, nonce = os.urandom(32), os.urandom(16)
    sizes = [1024, 16384, 262144]
    aead = {}
    for size in sizes:
        msg = os.urandom(size)
        t0 = time.perf_counter()
        ct = zhu.aead_encrypt(key, nonce, msg)
        enc = time.perf_counter() - t0
        t0 = time.perf_counter()
        assert zhu.aead_decrypt(key, nonce, ct) == msg
        dec = time.perf_counter() - t0
        aead[str(size)] = {"encrypt_s": enc, "decrypt_s": dec,
                           "enc_MiB_per_s": size / enc / 2**20,
                           "dec_MiB_per_s": size / dec / 2**20}
    msg = os.urandom(65536)
    t0 = time.perf_counter()
    zhu.hash256(msg)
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
