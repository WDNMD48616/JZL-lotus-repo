# Cryptanalysis — open questions

English | [简体中文](CRYPTANALYSIS.md)

This file lists the directions we most want independently tested. Reproducible distinguishers, key-recovery attacks, tag forgeries, collisions/preimages, structural analyses, or refutations are welcome; please follow `SECURITY.md` and `CONTRIBUTING.md`.

> First read [`cryptanalysis/REPORT.md`](cryptanalysis/REPORT.md): that is the **designer's/assistant's own** adversarial self-analysis, not an independent review. It found no full-round distinguisher in the tested statistical families, but sample sizes are limited and it is not a security proof.

## Targets

- **JZL-512** (`jiazi-lotus/`): 60 rounds; 10 Heavenly Stems / 12 Earthly Branches / 60 Jiazi schedule; eight lotus petals (inner-outer fold → ring shift → neighbor fold); `petal_fold` includes a fifth feedback step.
- **ZHU-512** (`zhu-512/`): 16-round Feistel; round function applies six `spark` steps (add, rotate, XOR, odd-constant multiply).
- Both use the same mode skeleton: duplex AEAD (key 256 / nonce 128 / tag 128; rate and capacity 256 bits), sponge hash-256, XOF; v1.1 optional HMAC-SHA-256 key-commitment wrapper.

## Priority P0: permutation and schedule

1. **Invariant subspaces / zero patterns**: are there other linear/affine subspace or zero-word invariants? The initial JZL version had a 256-dimensional invariant subspace ("all odd-index words stay zero"; fixed in v1.0, see `jiazi-lotus/SPEC.md` §5.6). Are there others after the fix?
2. **Optimal differential/linear trails**: build MILP/SAT models for `petal_fold` (with feedback) and the Feistel `spark` rounds; find optimal/high-probability trails for reduced and full rounds; check for distinguishers better than random.
3. **Integral / division property / cube attacks**: an 8-bit cube screen returned to random after increasing samples, but no division-property or higher-order analysis has been done.
4. **Algebraic structure**: the interaction of odd multiplication (triangular in low bits mod 2^64) with addition carries; algebraic-degree growth; possible algebraic invariants or low-degree relations.
5. **Related-key, slide, rotational/reflection symmetry**: JZL's schedule has period 60, ZHU's 16; check whether constant injection and symmetry allow slide/rotational trails.
6. **Are the round counts justified?** JZL's 60 rounds come from the sexagenary cycle rather than a security proof; likewise ZHU's 16. Are there reduced-round attacks (e.g., 20/30/40-round JZL, 8/12-round ZHU)?

## Priority P1: modes and protocol

1. **Duplex security arguments**: standard reduction for padding, domain separation, and taking tag words `x4,x5` from capacity; the real permutation is not ideal, so bounds are heuristic.
2. **Hash**: collision/preimage/multicollision/length-extension classes; is the c/2 bound for 256-bit capacity achievable?
3. **Key-commitment wrapper**: under what model does the v1.1 HMAC-SHA-256 wrapper provide key commitment / multi-key ambiguity resistance? Any encoding ambiguities?
4. **Nonce reuse and misuse resistance**: nonce reuse immediately breaks confidentiality (confirmed); a SIV-like variant would require separate analysis and is not implemented.
5. **Implementation level**: Python is not constant-time; Java uses fixed loops but is not side-channel measured; `webtest` is a local server; memory/DoS issues (XOF `outlen` cap, very large inputs).

## Known boundaries (not bugs)

- Reusing the same key+nonce → keystream reuse, confidentiality broken (PoC in `cryptanalysis/results.json`, `nonce_reuse_poc`).
- Neither suite is nonce-misuse resistant; JZL's KC wrapper does not change that.
- Reference implementations claim no side-channel or fault-attack resistance.
- No third-party review; no "proven secure" claim.

## How to submit

- Reproducible scripts plus raw results preferred; state the version/tag.
- If a bias is found only on reduced rounds or tiny samples, state sample size, random seeds, and multiple-comparison handling; negative results clarifying boundaries are appreciated.
- Do not submit real keys, real ciphertexts, or personal data. Use synthetic data and minimal reproductions.

## Coverage of the designer self-analysis (to avoid duplication)

`cryptanalysis/redteam.py` already performs (~8 s):

- JZL 60-round / ZHU 16-round schedule uniqueness and minimal period;
- word-level diffusion from a single nonzero word; sampling of all 255 support patterns (4 states each);
- differential sampling with 3 input differences × 128 random bases (reduced rounds through full rounds);
- 512×512 single-bit input/output linear-correlation scan (reduced rounds M=512; full rounds M=2048);
- two 8-bit cubes × 3 bases (outliers rechecked at 20/100 bases in `cube_followup.py`);
- nonce-reuse PoC;
- conclusions and limitations in `cryptanalysis/REPORT.md` §0 and §4.

**Not done:** MILP/SAT optimal trails, division property, algebraic elimination/degree, related-key attacks, side channels, full-round key recovery or tag forgery, complete formal mode proofs.
