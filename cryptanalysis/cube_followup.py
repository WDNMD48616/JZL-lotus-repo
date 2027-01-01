#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""对 redteam.py 立方/积分实验中出现的离群点做加样本复核（JZL-512）。

背景: 3 个随机基的初筛里，JZL 约化轮 r=4 的 x0 立方有 275.3 个平衡位（随机期望 256，
标准差约 11.3）。该数字可能只是小样本噪声。本脚本:
  1) 用 20 个基重扫 r=2..60 的两种立方，检查 275.3 是否复现；
  2) 对复扫中仍偏高的 r=12 x4、r=60 x0、r=60 x4 用 100 个基复核。

输出: stdout + followup.json
运行: python cube_followup.py
"""
from __future__ import annotations

import json
import math
import random
import statistics
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "jiazi-lotus"))
import jzl  # noqa: E402


def cube(rounds: int, cube_bits: list[int], bases: int, seed: int) -> list[int]:
    rng = random.Random(seed)
    counts = []
    for _ in range(bases):
        st = [rng.getrandbits(64) for _ in range(8)]
        acc = [0] * 8
        for comb in range(1 << len(cube_bits)):
            x = list(st)
            for k, pos in enumerate(cube_bits):
                if (comb >> k) & 1:
                    x[pos // 64] ^= 1 << (pos % 64)
            y = list(x)
            for t in range(rounds):
                y = jzl.round_forward(y, t)
            for i in range(8):
                acc[i] ^= y[i]
        counts.append(sum(64 - w.bit_count() for w in acc))
    return counts


def summarize(c: list[int], bases: int) -> dict:
    mean = statistics.mean(c)
    return {
        "bases": bases,
        "mean_balanced": round(mean, 2),
        "stdev": round(statistics.pstdev(c), 2),
        "min": min(c),
        "max": max(c),
        "z_vs_256": round((mean - 256) / (math.sqrt(128) / math.sqrt(bases)), 2),
    }


def main() -> int:
    out: dict = {"note": "inflated-sample follow-up of small-sample cube-sum outliers"}
    sweep = {}
    for rounds in (2, 3, 4, 5, 6, 8, 12, 16, 60):
        for name, bits in (("x0_bits0_7", list(range(0, 8))), ("x4_bits0_7", list(range(256, 264)))):
            c = cube(rounds, bits, 20, seed=900 + rounds)
            sweep[f"r{rounds}_{name}"] = summarize(c, 20)
    out["sweep_20_bases"] = sweep
    for k, v in sweep.items():
        print("20b", k, v["mean_balanced"], "z=", v["z_vs_256"])

    recheck = {}
    for rounds, bits, name in (
        (12, list(range(256, 264)), "x4_bits0_7"),
        (60, list(range(0, 8)), "x0_bits0_7"),
        (60, list(range(256, 264)), "x4_bits0_7"),
    ):
        c = cube(rounds, bits, 100, seed=4242 + rounds)
        recheck[f"r{rounds}_{name}"] = summarize(c, 100)
    out["recheck_100_bases"] = recheck
    for k, v in recheck.items():
        print("100b", k, v["mean_balanced"], "z=", v["z_vs_256"])

    (HERE / "followup.json").write_text(json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("wrote followup.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
