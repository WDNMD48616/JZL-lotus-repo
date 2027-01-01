# Jiazi Lotus JZL-512 × Zhu ZHU-512

**Status: experimental research prototypes · not peer-reviewed · no security claims · v1.1.0**

English | [简体中文](README.md)

Two self-designed ARX sponge/duplex cipher suites — **Jiazi Lotus JZL-512** and **Zhu ZHU-512** — with full specifications, Python and Java reference implementations, known-answer tests (KATs), and reproducible designer self-analysis. This repository exists to invite public scrutiny and testing; it is not a deployable encryption product.

---

## ⚠️ Read first: status and scope

- **Experimental research code. Not peer-reviewed and not independently cryptanalyzed.** The analysis report here is a designer self-analysis by the same author/assistant, not a third-party review.
- **No security guarantees. Do not use it to protect real data, production systems, or anything requiring confidentiality or integrity.**
- If you need real security, use standard algorithms that have been publicly reviewed for years (e.g., AES-GCM, ChaCha20-Poly1305, SHA-2/SHA-3 families).
- Neither cipher is nonce-misuse resistant: reusing a nonce under the same key immediately breaks confidentiality (PoC in `cryptanalysis/` and tests).
- The Python and Java reference implementations target correctness and readability. The Python code is not constant-time; the Java code makes no side-channel claims.
- **During development, JZL-512 had a real invariant-subspace defect** (the initial 4-step `petal_fold` left a 256-dimensional subspace where all odd-index words stay zero). The v1.0 release added a fifth "feedback" step and keeps regression tests; see `jiazi-lotus/SPEC.md` §5.6. That history is itself a reason new ciphers must be analyzed publicly.

---

## The two suites

| Suite | Design highlights | Core file |
|---|---|---|
| **Jiazi Lotus JZL-512** | 60-round ARX permutation: the **10 Heavenly Stems** choose two sets of rotations, the **12 Earthly Branches** choose odd multipliers, the **60 Jiazi cycle** gives 60 round labels and round constants; the **eight lotus petals** define the state layout and the round structure (inner-outer fold → ring shift → neighbor fold) | [`jiazi-lotus/SPEC.md`](jiazi-lotus/SPEC.md) |
| **Zhu ZHU-512** | 16-round ARX-Feistel permutation; round function is six "spark" steps (add, rotate, XOR, odd-constant multiply); a simpler companion design | [`zhu-512/SPEC.md`](zhu-512/SPEC.md) |

Common parameters:

- 512-bit state (8 × 64-bit words); rate 256 bits, capacity 256 bits, 32-byte blocks; `10*` padding; little-endian bytes.
- AEAD: 256-bit key, 128-bit nonce, 128-bit tag; ciphertext length = plaintext length + 16 bytes.
- 256-bit hash; arbitrary-length XOF.
- Optional key-commitment wrapper (v1.1): `ct || tag || kc`, where `kc` is a 32-byte HMAC-SHA-256 value (JZL domain label `JZL-512-KC-*`, ZHU label `ZHU-512-KC-*`).
- Numeric constants are derived with SHA-256 domain labels (nothing-up-my-sleeve); the cultural motifs only determine structure and schedules, and **provide no security**.

The v1.1 `permute()`/`invert()` functions are mathematically equivalent optimizations; wire formats and v1.0 KATs are unchanged.

---

## What has been verified (correctness / consistency)

- **JZL-512 Python**: `test_jzl.py` has **40 tests**, all passing (stem/branch schedule, invertibility of `petal_fold`, round forward/inverse, zero-pattern/invariant-subspace regressions, KATs, boundary-length roundtrips, tamper rejection, optional KC wrapper).
- **ZHU-512 Python**: `test_zhu.py` has **33 tests**, all passing (permutation inverse, KATs, boundary-length roundtrips, tamper rejection, KC wrapper).
- **Java JZL-512** (JDK 17+, compiled with JDK 25 `javac --release 17`): `Main` selftest passes; `crosscheck.py` performs **42 checks** against the Python `kat.json` and matches bit-for-bit (permutation 5×2, AEAD 8×2, AEAD-KC 4×2, hash 5, XOF 3).
- **KAT generation is reproducible**: CI reruns `make_kat.py` and checks that `kat.json` is unchanged.
- **Designer self-analysis is reproducible**: `cryptanalysis/redteam.py` (~8 s) covers round schedule, word-level diffusion, differential sampling, single-bit linear scans, 8-bit cube sums, and a nonce-reuse PoC. No practical full-round distinguisher was found in the tested statistical families, but sample sizes are limited; this is not a security proof.

Indicative performance (order of magnitude only; see each README):

| Implementation | AEAD encrypt | AEAD decrypt | Hash | Permutation |
|---|---|---|---|---|
| JZL Python v1.1 | ≈0.12–0.14 MiB/s | ≈0.12–0.14 MiB/s | ≈0.14 MiB/s | ≈243–246 µs/call |
| ZHU Python v1.1 | ≈0.37–0.44 MiB/s | ≈0.37–0.44 MiB/s | ≈0.43–0.46 MiB/s | ≈69–81 µs/call |
| JZL Java (optimized, JBR 25, single-thread, 1 MiB) | ≈55.0–57.6 MiB/s | ≈56.6–58.7 MiB/s | ≈58.9–61.9 MiB/s | ≈0.54 µs/call |

---

## Quick start

Requires Python **3.10+** (tested on Python 3.14) and, for Java, **JDK 17+**.

### Python

```bash
# Jiazi Lotus JZL-512
cd jiazi-lotus
python test_jzl.py                  # 40 tests, including all KATs
python make_kat.py                  # regenerate kat.json from the reference implementation
python jzl.py selftest              # quick smoke test
python test_jzl.py --avalanche      # avalanche / bit-dependency statistics
python test_jzl.py --bench          # performance benchmark

# Zhu ZHU-512
cd ../zhu-512
python test_zhu.py                  # 33 tests
python make_kat.py
python zhu.py selftest
python test_zhu.py --avalanche
```

Minimal usage:

```python
import jzl
ct_tag = jzl.aead_encrypt(key, nonce, b"hello", b"ad")   # bytes: ct || tag(16)
pt = jzl.aead_decrypt(key, nonce, ct_tag, b"ad")          # raises jzl.AuthenticationError on failure
blob = jzl.aead_encrypt_kc(key, nonce, b"hello", b"ad")   # v1.1 optional: ct || tag || kc(32)
```

```python
import zhu
ct_tag = zhu.aead_encrypt(key, nonce, b"hello", b"ad")
pt = zhu.aead_decrypt(key, nonce, ct_tag, b"ad")
```

Empty-message KAT (key=0³², nonce=0¹⁶, AD=empty, plaintext=empty):

- JZL-512: `ct||tag = 7e7dc20db814a6e3ef1c240623197a1c`
- ZHU-512: `ct||tag = 4fc708c388bd39d5ce33bc276536ada9`

### Java (JZL-512)

```bash
cd jiazi-lotus/java
javac --release 17 -encoding UTF-8 -d out Jzl512.java Main.java Bench.java
java -cp out Main                 # selftest: JZL-512 Java selftest OK (v1.1.0)
java -cp out Jzl512 aead-enc <keyHex> <nonceHex> <adHex> <ptHex>
java -cp out Bench 1048576 5      # optional benchmark
python crosscheck.py --cp out --kat ../kat.json   # optional Python crosscheck
```

You can also open `jiazi-lotus/java` in IntelliJ IDEA, configure a JDK 17+, and run `Main.java`. See [`jiazi-lotus/java/README.md`](jiazi-lotus/java/README.md).

### Local web test bench (optional)

```bash
cd webtest
python server.py --port 8765 --bind 127.0.0.1
# open http://127.0.0.1:8765
```

The page binds to 127.0.0.1 only and supports local ZHU/JZL AEAD encrypt/decrypt, hash, XOF, and permutation demos.

---

## Repository layout

```
.
├─ README.md / README.en.md   Chinese / English top-level docs
├─ LICENSE                   MIT
├─ SECURITY.md / .en.md      security statement and reporting
├─ CONTRIBUTING.md / .en.md  tests, versioning, PR rules
├─ CRYPTANALYSIS.md / .en.md open cryptanalysis questions
├─ .github/workflows/        CI: Python tests, Java build + crosscheck, self-analysis
├─ jiazi-lotus/
│  ├─ SPEC.md                JZL-512 specification v1.1 (Chinese)
│  ├─ jzl.py                 Python reference implementation v1.1
│  ├─ test_jzl.py            40 tests + avalanche + benchmark
│  ├─ make_kat.py / kat.json KAT generator and 25 known-answer vectors
│  ├─ verify_spec.py         checks vectors/constants quoted in the spec
│  ├─ avalanche.json         raw avalanche statistics
│  └─ java/
│     ├─ Jzl512.java         Java reference implementation (optimized)
│     ├─ Main.java           entry point: no args runs selftest
│     ├─ Bench.java          single-thread benchmark
│     ├─ crosscheck.py       42-check cross-language KAT verification
│     └─ README.md
├─ zhu-512/
│  ├─ SPEC.md                ZHU-512 specification v1.1 (Chinese)
│  ├─ zhu.py                 Python reference implementation v1.1
│  ├─ test_zhu.py            33 tests
│  ├─ make_kat.py / kat.json 25 KATs
│  ├─ verify_spec.py
│  └─ avalanche.json
├─ cryptanalysis/
│  ├─ REPORT.md              designer adversarial self-analysis (not independent)
│  ├─ redteam.py             six reproducible experiment families
│  ├─ results.json           raw results
│  ├─ cube_followup.py       larger-sample cube follow-up
│  └─ followup.json
└─ webtest/                  local browser test bench (optional)
```

**Language note:** the detailed specifications (`SPEC.md`), the self-analysis report, and the Java README are currently written in Chinese. This English README summarizes the full project; the Chinese docs are the primary specifications.

---

## Design summary (for first-time readers)

### Jiazi Lotus JZL-512

- The state is eight petals: outer petals `x0..x3` (rate), inner petals `x4..x7` (capacity).
- Each round `t = 0..59` is labeled by the sexagenary cycle (`Jiazi, Yichou, ..., Guihai`):
  - stem `s = t mod 10` selects two rotation sets `ROTA[s]`, `ROTB[s]`;
  - branch `b = t mod 12` selects the odd multiplier `KMUL[b]`;
  - round constant `RC[t]` is XORed into `x0`;
  - inner-outer fold (0,4)(1,5)(2,6)(3,7) → ring shift by one → neighbor fold (0,1)(2,3)(4,5)(6,7).
- Two-word `petal_fold(a,b,r,k)`: `a+=b; b=ROTL(b^a,r); b*=k; a+=b; b^=ROTL(a,64-r)`. The last step ("feedback") is essential for removing the invariant subspace; its inverse is explicit.
- Full specification: [`jiazi-lotus/SPEC.md`](jiazi-lotus/SPEC.md) (Chinese).

### Zhu ZHU-512

- 16-round Feistel (two 4-word halves); the round function applies six "spark" steps to the right half (add, rotate, XOR, odd-constant multiply, word rotation).
- Specification: [`zhu-512/SPEC.md`](zhu-512/SPEC.md) (Chinese).

---

## Self-analysis report (important: not independent)

[`cryptanalysis/REPORT.md`](cryptanalysis/REPORT.md) records the designer's adversarial self-analysis:

- Round schedule: JZL 60 unique labels/constants with minimal period 60; ZHU 16 unique round descriptors with minimal period 16.
- Word-level diffusion: after 2 rounds a single nonzero word spreads to all 8 words in both; 255 word-support patterns × 4 random states showed no zero output word.
- Full-round differential sampling (3 input differences × 128 bases), single-bit linear scans (512×512 pairs, M=2048), and 8-bit cube sums showed no obvious full-round distinguisher.
- A nonce-reuse PoC immediately breaks confidentiality (both suites).
- Small-sample cube outliers were rechecked with larger samples (`cube_followup.py` / `followup.json`).

**Limits:** same-designer self-analysis; small samples; no MILP/SAT optimal-trail search, division property, algebraic/invariant-subspace proofs, related-key/slide/rotational analysis, or key recovery. See report §4.

---

## Contributing, testing, and reporting

- Implementation bugs, KAT mismatches, cross-language interoperability issues, and cryptanalysis results are welcome.
- Before trying attacks, see the open questions in [`CRYPTANALYSIS.md`](CRYPTANALYSIS.md) (English: [`CRYPTANALYSIS.en.md`](CRYPTANALYSIS.en.md)).
- Reporting scope and contact: [`SECURITY.md`](SECURITY.md) / [`SECURITY.en.md`](SECURITY.en.md).
- Contribution rules: [`CONTRIBUTING.md`](CONTRIBUTING.md) / [`CONTRIBUTING.en.md`](CONTRIBUTING.en.md).
- **Changing rounds, constants, `petal_fold` steps, padding, or wire format = a new version**: update the spec, regenerate KATs, and explain why. Do not smuggle algorithm changes in as "optimizations".
- CI verifies correctness, consistency, and reproducibility — not security.

---

## License

MIT, see [`LICENSE`](LICENSE). Code and docs are provided "as is", without warranty. The cultural motifs (Heavenly Stems/Earthly Branches, lotus) are design inspiration only and provide no security basis.
