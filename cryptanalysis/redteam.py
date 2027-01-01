#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ZHU-512 与 甲子莲 JZL-512 的对抗性自分析（red-team self-analysis）。

定位
----
* 这不是"独立第三方密码分析"。脚本由同一设计者/同一助手编写，目的是用可复现的
  对抗实验暴露明显的结构弱点、统计异常或错误假设；任何"未发现攻击"的结论都
  不能替代公开审查。
* 覆盖：轮调度周期性/唯一性、字级扩散与零模式（不变子空间筛查）、约化轮与
  完整轮的差分分布抽样、单比特线性相关性扫描、8 位立方（积分）和、nonce 复用。
* 局限：抽样统计；没有做 MILP/SAT 最优差分/线性迹搜索、代数消元、相关密钥、
  侧信道、密钥恢复或对模式层的形式化证明工作。

运行:  python redteam.py [--out results.json]
"""
from __future__ import annotations

import argparse
import json
import math
import random
import statistics
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "jiazi-lotus"))
sys.path.insert(0, str(ROOT / "zhu-512"))

import jzl  # noqa: E402
import zhu  # noqa: E402

MASK = (1 << 64) - 1
BITS = 512


# ---------------------------------------------------------------------------
# 约化轮置换
# ---------------------------------------------------------------------------
def rounds_of(alg: str, state, r: int) -> list[int]:
    """前 r 轮：JZL 从甲子(0)起；ZHU 从第 0 轮起。"""
    if alg == "jzl":
        x = list(state)
        for t in range(r):
            x = jzl.round_forward(x, t)
        return x
    if alg == "zhu":
        L = list(state[:4])
        R = list(state[4:8])
        for rnd in range(r):
            f = zhu.round_function(R[0], R[1], R[2], R[3], rnd)
            L, R = R, [L[i] ^ f[i] for i in range(4)]
        return L + R
    raise ValueError(alg)


def full_rounds(alg: str) -> int:
    return jzl.ROUNDS if alg == "jzl" else zhu.ROUNDS


# ---------------------------------------------------------------------------
# 1. 轮调度审计
# ---------------------------------------------------------------------------
def _min_period(seq) -> int:
    n = len(seq)
    for p in range(1, n + 1):
        if all(seq[i] == seq[(i + p) % n] for i in range(n)):
            return p
    return n


def exp_schedule() -> dict:
    jzl_sched = [(jzl.ROTA[t % 10], jzl.ROTB[t % 10], jzl.KMUL[t % 12], jzl.RC[t]) for t in range(60)]
    jzl_shape = [(jzl.ROTA[t % 10], jzl.ROTB[t % 10], jzl.KMUL[t % 12]) for t in range(60)]

    zhu_desc = []
    for r in range(zhu.ROUNDS):
        zhu_desc.append((zhu.RC[r], tuple(zhu.KMUL[(r + j) % len(zhu.KMUL)] for j in range(zhu.SPARKS))))

    return {
        "jzl": {
            "rounds": jzl.ROUNDS,
            "unique_round_labels": len({jzl.ganzhi_name(t) for t in range(jzl.ROUNDS)}),
            "unique_rc": len(set(jzl.RC)),
            "rc_all_nonzero": all(rc != 0 for rc in jzl.RC),
            "rotation_mul_shape_min_period": _min_period(jzl_shape),
            "full_schedule_min_period": _min_period(jzl_sched),
            "rota_range": [min(jzl.ROTA), max(jzl.ROTA)],
            "rotb_range": [min(jzl.ROTB), max(jzl.ROTB)],
            "kmul_all_odd": all(k & 1 for k in jzl.KMUL),
        },
        "zhu": {
            "rounds": zhu.ROUNDS,
            "unique_rc": len(set(zhu.RC)),
            "unique_round_descriptors": len(set(zhu_desc)),
            "full_schedule_min_period": _min_period(zhu_desc),
            "kmul_all_odd": all(k & 1 for k in zhu.KMUL),
            "rc_all_nonzero": all(rc != 0 for rc in zhu.RC),
        },
    }


# ---------------------------------------------------------------------------
# 2. 字级扩散：单个非零字经 r 轮后落在几个字里
# ---------------------------------------------------------------------------
def _support(x) -> int:
    return sum(1 for w in x if w != 0)


def exp_support_diffusion(alg: str, rounds_list, per_pos: int = 8, seed: int = 101) -> list[dict]:
    rng = random.Random(seed)
    rows = []
    for r in rounds_list:
        sups = []
        for pos in range(8):
            for _ in range(per_pos):
                st = [0] * 8
                st[pos] = rng.getrandbits(64) | 1
                sups.append(_support(rounds_of(alg, st, r)))
        rows.append({
            "rounds": r,
            "samples": len(sups),
            "mean_nonzero_words": statistics.mean(sups),
            "min_nonzero_words": min(sups),
            "max_nonzero_words": max(sups),
            "fraction_full_8_words": sum(1 for s in sups if s == 8) / len(sups),
        })
    return rows


def exp_full_word_support(alg: str, samples_per_mask: int = 4, seed: int = 202) -> dict:
    """对全部 255 个非零字支持集，各抽若干随机非零值，跑满轮后看是否仍有零字。"""
    rng = random.Random(seed)
    full = full_rounds(alg)
    tested = 0
    fails = 0
    min_sup = 8
    for mask in range(1, 256):
        for _ in range(samples_per_mask):
            st = [0] * 8
            for i in range(8):
                if (mask >> i) & 1:
                    st[i] = rng.getrandbits(64) | 1
            sup = _support(rounds_of(alg, st, full))
            tested += 1
            if sup != 8:
                fails += 1
                min_sup = min(min_sup, sup)
    return {
        "rounds": full, "patterns": 255, "samples_per_pattern": samples_per_mask,
        "states_tested": tested, "states_with_zero_output_word": fails,
        "min_output_nonzero_words": min_sup if fails else 8,
    }


# ---------------------------------------------------------------------------
# 3. 差分抽样：固定输入差，观察约化轮输出的 XOR 差分布
# ---------------------------------------------------------------------------
DELTAS = [
    ("x0_bit0", [1, 0, 0, 0, 0, 0, 0, 0]),
    ("x0_bit63", [1 << 63, 0, 0, 0, 0, 0, 0, 0]),
    ("x0_all_ones", [MASK, 0, 0, 0, 0, 0, 0, 0]),
]


def exp_differentials(alg: str, rounds_list, samples: int = 128, seed: int = 303) -> list[dict]:
    rng = random.Random(seed)
    rows = []
    for dname, delta in DELTAS:
        for r in rounds_list:
            hws = []
            seen: dict[tuple, int] = {}
            zero_word_states = 0
            for _ in range(samples):
                st = [rng.getrandbits(64) for _ in range(8)]
                st2 = [a ^ b for a, b in zip(st, delta)]
                out1 = rounds_of(alg, st, r)
                out2 = rounds_of(alg, st2, r)
                dd = tuple(a ^ b for a, b in zip(out1, out2))
                hws.append(sum(w.bit_count() for w in dd))
                seen[dd] = seen.get(dd, 0) + 1
                if any(w == 0 for w in dd):
                    zero_word_states += 1
            max_freq = max(seen.values())
            rows.append({
                "delta": dname, "rounds": r, "samples": samples,
                "mean_hd": statistics.mean(hws),
                "stdev_hd": statistics.pstdev(hws),
                "min_hd": min(hws), "max_hd": max(hws),
                "distinct_output_diffs": len(seen),
                "max_observed_freq": max_freq,
                "max_observed_prob": max_freq / samples,
                "samples_with_zero_output_word": zero_word_states,
            })
    return rows


# ---------------------------------------------------------------------------
# 4. 单比特线性偏差扫描（位切片 + 大整数并行）
# ---------------------------------------------------------------------------
def _bit_slices(alg: str, r: int, m: int, rng: random.Random):
    X = [0] * BITS
    Y = [0] * BITS
    for k in range(m):
        st = [rng.getrandbits(64) for _ in range(8)]
        out = rounds_of(alg, st, r)
        flag = 1 << k
        for wi in range(8):
            v = st[wi]
            base = wi * 64
            while v:
                lsb = v & -v
                X[base + lsb.bit_length() - 1] |= flag
                v ^= lsb
            v = out[wi]
            while v:
                lsb = v & -v
                Y[base + lsb.bit_length() - 1] |= flag
                v ^= lsb
    return X, Y


def exp_linear_scan(alg: str, rounds_list, m_small: int = 512, m_full: int = 2048, seed: int = 404) -> list[dict]:
    """扫描全部 512 个输入单比特与 512 个输出单比特的线性相关性 corr = E[(-1)^(x⊕y)]。
    这里只覆盖"单比特掩码"家族，不是全部线性逼近。"""
    full = full_rounds(alg)
    rng = random.Random(seed)
    rows = []
    for r in rounds_list:
        m = m_full if r == full else m_small
        X, Y = _bit_slices(alg, r, m, rng)
        px = [v.bit_count() for v in X]
        py = [v.bit_count() for v in Y]
        best_abs = -1.0
        best = (0.0, 0, 0)
        for i in range(BITS):
            xi = X[i]
            pxi = px[i]
            for j in range(BITS):
                a = (xi & Y[j]).bit_count()
                corr = (m - 2 * (pxi + py[j]) + 4 * a) / m
                if abs(corr) > best_abs:
                    best_abs = abs(corr)
                    best = (corr, i, j)
        rows.append({
            "rounds": r, "samples": m, "pairs_tested": BITS * BITS,
            "max_abs_corr": best_abs, "signed_corr_at_max": best[0],
            "input_bit": best[1], "output_bit": best[2],
            "noise_sd_if_independent": 1.0 / math.sqrt(m),
        })
    return rows


# ---------------------------------------------------------------------------
# 5. 8 位立方（积分）和：对一个字的 8 个比特取遍 256 个值，观察输出异或和
# ---------------------------------------------------------------------------
def exp_cube(alg: str, rounds_list, cube_bits: list[int], bases: int = 3, seed: int = 505) -> list[dict]:
    rng = random.Random(seed)
    rows = []
    for r in rounds_list:
        counts = []
        for _ in range(bases):
            st = [rng.getrandbits(64) for _ in range(8)]
            acc = [0] * 8
            for comb in range(1 << len(cube_bits)):
                x = list(st)
                for k, pos in enumerate(cube_bits):
                    if (comb >> k) & 1:
                        x[pos // 64] ^= 1 << (pos % 64)
                out = rounds_of(alg, x, r)
                for i in range(8):
                    acc[i] ^= out[i]
            counts.append(sum(64 - w.bit_count() for w in acc))
        rows.append({
            "rounds": r, "cube_bits": len(cube_bits), "bases": bases,
            "balanced_output_bits_per_base": counts,
            "mean_balanced": statistics.mean(counts),
            "random_expectation_mean": 256.0,
            "random_expectation_sd": math.sqrt(256 * 0.5 * 0.5),
        })
    return rows


# ---------------------------------------------------------------------------
# 6. nonce 复用 PoC
# ---------------------------------------------------------------------------
def exp_nonce_reuse() -> dict:
    out = {}
    for name, mod in (("jzl", jzl), ("zhu", zhu)):
        key = bytes(range(32))
        nonce = bytes(range(16))
        p1 = b"A" * 32
        p2 = b"B" * 32
        c1 = mod.aead_encrypt(key, nonce, p1, b"")
        c2 = mod.aead_encrypt(key, nonce, p2, b"")
        x_ct = bytes(x ^ y for x, y in zip(c1[:32], c2[:32]))
        x_pt = bytes(x ^ y for x, y in zip(p1, p2))
        out[name] = {
            "two_messages_same_key_nonce": True,
            "ciphertext_xor_equals_plaintext_xor": x_ct == x_pt,
            "distinct_ciphertexts": c1 != c2,
            "note": "nonce reused => keystream reuse; confidentiality broken immediately",
        }
    return out


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
JZL_SUPPORT_ROUNDS = [1, 2, 3, 4, 5, 6, 8, 10, 12, 16, 24, 32, 40, 60]
ZHU_SUPPORT_ROUNDS = [1, 2, 3, 4, 5, 6, 8, 10, 12, 14, 16]
JZL_DIFF_ROUNDS = [1, 2, 3, 4, 5, 6, 8, 10, 12, 16, 24, 32, 40, 60]
ZHU_DIFF_ROUNDS = [1, 2, 3, 4, 5, 6, 8, 10, 12, 14, 16]
JZL_LINEAR_ROUNDS = [1, 2, 3, 4, 6, 8, 12, 16, 60]
ZHU_LINEAR_ROUNDS = [1, 2, 3, 4, 6, 8, 12, 16]
JZL_CUBE_ROUNDS = [1, 2, 3, 4, 6, 8, 12, 16, 60]
ZHU_CUBE_ROUNDS = [1, 2, 3, 4, 6, 8, 12, 16]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(HERE / "results.json"))
    args = ap.parse_args()

    t0 = time.time()
    res: dict = {
        "note": ("对抗性自分析，不是独立第三方密码分析；统计抽样不能证明安全。"
                 "脚本由同一设计者/助手编写。"),
        "schedule_audit": exp_schedule(),
        "negative_controls": {
            "note": "开发期初版 JZL 的 4 步 petal_fold 存在'奇数位字恒为零'不变子空间；"
                    "正式版已修正，回归测试见 jiazi-lotus/test_jzl.py。",
            "jzl_initial_4step_defect_fixed_in_v1_0": True,
        },
    }
    print("[1/6] schedule audit done")
    res["word_diffusion"] = {
        "jzl": exp_support_diffusion("jzl", JZL_SUPPORT_ROUNDS),
        "zhu": exp_support_diffusion("zhu", ZHU_SUPPORT_ROUNDS),
    }
    res["full_word_support"] = {
        "jzl": exp_full_word_support("jzl"),
        "zhu": exp_full_word_support("zhu"),
    }
    print("[2/6] word-support diffusion done")
    res["differential"] = {
        "jzl": exp_differentials("jzl", JZL_DIFF_ROUNDS),
        "zhu": exp_differentials("zhu", ZHU_DIFF_ROUNDS),
    }
    print("[3/6] differential sampling done")
    res["linear_single_bit"] = {
        "jzl": exp_linear_scan("jzl", JZL_LINEAR_ROUNDS),
        "zhu": exp_linear_scan("zhu", ZHU_LINEAR_ROUNDS),
    }
    print("[4/6] single-bit linear scan done")
    res["cube_integral"] = {
        "jzl": {
            "x0_bits0_7": exp_cube("jzl", JZL_CUBE_ROUNDS, list(range(0, 8))),
            "x4_bits0_7": exp_cube("jzl", JZL_CUBE_ROUNDS, list(range(256, 264))),
        },
        "zhu": {
            "x0_bits0_7": exp_cube("zhu", ZHU_CUBE_ROUNDS, list(range(0, 8))),
            "x4_bits0_7": exp_cube("zhu", ZHU_CUBE_ROUNDS, list(range(256, 264))),
        },
    }
    print("[5/6] cube/integral sums done")
    res["nonce_reuse_poc"] = exp_nonce_reuse()
    res["generic_attack_costs"] = {
        "exhaustive_key_search": "2^256 (key is 256 bits)",
        "tag_forgery_per_attempt": "2^-128 (128-bit tag, capacity 256)",
        "hash_collision_generic": "~2^128 (256-bit digest; c/2 bound)",
        "hash_preimage_generic": "~2^256",
        "sponge_capacity_bound": "~2^128 generic security level from c=256",
        "nonce_reuse": "breaks confidentiality (keystream reuse); see nonce_reuse_poc",
        "key_commitment": "absent in JZL-512; optional HMAC wrapper exists for ZHU-512 v1.1 only",
    }
    res["elapsed_s"] = round(time.time() - t0, 2)

    Path(args.out).write_text(json.dumps(res, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[6/6] wrote {args.out}  elapsed={res['elapsed_s']}s")

    # ---- 控制台摘要 ----
    print("\n== schedule ==")
    print(json.dumps(res["schedule_audit"], ensure_ascii=False))
    print("\n== full word-support ==")
    print(json.dumps(res["full_word_support"], ensure_ascii=False))
    print("\n== differential: full-round max_observed_prob ==")
    for alg in ("jzl", "zhu"):
        full = full_rounds(alg)
        rows = [x for x in res["differential"][alg] if x["rounds"] == full]
        print(alg, [(x["delta"], x["max_observed_prob"], x["distinct_output_diffs"], x["samples"]) for x in rows])
    print("\n== linear single-bit: full-round and peak ==")
    for alg in ("jzl", "zhu"):
        rows = res["linear_single_bit"][alg]
        full = full_rounds(alg)
        print(alg, "full:", [(x["rounds"], x["max_abs_corr"], x["samples"]) for x in rows if x["rounds"] == full])
        peak = max(rows, key=lambda x: x["max_abs_corr"])
        print(alg, "peak over tested rounds:", peak["rounds"], round(peak["max_abs_corr"], 4), "M=", peak["samples"])
    print("\n== cube integral: full-round balanced bits ==")
    for alg in ("jzl", "zhu"):
        full = full_rounds(alg)
        for cname in ("x0_bits0_7", "x4_bits0_7"):
            row = [x for x in res["cube_integral"][alg][cname] if x["rounds"] == full][0]
            print(alg, cname, row["balanced_output_bits_per_base"])
    print("\n== nonce reuse ==")
    print(json.dumps(res["nonce_reuse_poc"], ensure_ascii=False))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
