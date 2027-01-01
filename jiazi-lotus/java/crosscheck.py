#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""用 Python 版 kat.json 交叉验证 Java 版 JZL-512。

用法:
    python crosscheck.py [--java PATH_TO_JAVA]
默认使用本机 IDEA 自带 JBR 的 java.exe（可用 --java 覆盖）。
需先编译：javac --release 17 -encoding UTF-8 -d out Jzl512.java Main.java
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def default_java() -> str:
    """优先 JAVA_HOME，其次 PATH 上的 java；不再硬编码任何本机路径。"""
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        candidate = Path(java_home) / "bin" / ("java.exe" if os.name == "nt" else "java")
        if candidate.exists():
            return str(candidate)
    return shutil.which("java") or "java"


def run(java: str, cp: str, args: list[str]) -> str:
    proc = subprocess.run([java, "-cp", cp, "Jzl512", *args], capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        raise RuntimeError(f"java {' '.join(args[:1])} failed rc={proc.returncode}: {proc.stderr.strip()}")
    return proc.stdout.strip()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--java", default=default_java())
    ap.add_argument("--cp", default=str(HERE / "out"))
    ap.add_argument("--kat", default=str(HERE.parent / "kat.json"))
    args = ap.parse_args()

    kat = json.loads(Path(args.kat).read_text(encoding="utf-8"))
    checks = 0

    # 置换 KAT
    for v in kat["permutation"]:
        got = run(args.java, args.cp, ["perm", v["input_hex"]])
        assert got == v["output_hex"], ("perm", v["name"], got)
        checks += 1
        got = run(args.java, args.cp, ["perm-inv", v["output_hex"]])
        assert got == v["input_hex"], ("perm-inv", v["name"], got)
        checks += 1

    # AEAD KAT
    for v in kat["aead"]:
        got = run(args.java, args.cp, ["aead-enc", v["key_hex"], v["nonce_hex"], v["ad_hex"], v["plaintext_hex"]])
        assert got == v["ciphertext_and_tag_hex"], ("aead-enc", v["name"], got)
        checks += 1
        got = run(args.java, args.cp, ["aead-dec", v["key_hex"], v["nonce_hex"], v["ad_hex"],
                                       v["ciphertext_and_tag_hex"]])
        assert got == v["plaintext_hex"], ("aead-dec", v["name"], got)
        checks += 1

    # AEAD-KC KAT
    for v in kat["aead_kc"]:
        got = run(args.java, args.cp, ["kc-enc", v["key_hex"], v["nonce_hex"], v["ad_hex"], v["plaintext_hex"]])
        assert got == v["ciphertext_tag_kc_hex"], ("kc-enc", v["name"], got)
        checks += 1
        got = run(args.java, args.cp, ["kc-dec", v["key_hex"], v["nonce_hex"], v["ad_hex"],
                                       v["ciphertext_tag_kc_hex"]])
        assert got == v["plaintext_hex"], ("kc-dec", v["name"], got)
        checks += 1

    # HASH KAT
    for v in kat["hash"]:
        got = run(args.java, args.cp, ["hash", v["msg_hex"]])
        assert got == v["digest_hex"], ("hash", v["name"], got)
        checks += 1

    # XOF KAT
    for v in kat["xof"]:
        got = run(args.java, args.cp, ["xof", v["msg_hex"], str(v["outlen"])])
        assert got == v["output_hex"], ("xof", v["name"], got)
        checks += 1

    print(f"Java crosscheck OK: {checks} checks against kat.json "
          f"(perm {len(kat['permutation'])}×2, aead {len(kat['aead'])}×2, "
          f"kc {len(kat['aead_kc'])}×2, hash {len(kat['hash'])}, xof {len(kat['xof'])})")
    return 0


if __name__ == "__main__":
    t0 = time.time()
    rc = main()
    print(f"elapsed {time.time() - t0:.1f}s")
    raise SystemExit(rc)
