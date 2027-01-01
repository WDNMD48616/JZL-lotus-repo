# Security Policy

English | [简体中文](SECURITY.md)

## Research-prototype statement

**JZL-512 (Jiazi Lotus) and ZHU-512 (Zhu) are experimental, independently unreviewed cryptographic research prototypes. They come with no security guarantees.**
Do not use them to protect real data, production systems, credentials, or anything that requires confidentiality or integrity.

Currently supported scope is limited to:

- the reference implementations for the repository's `v1.1.x` tags (Python and Java JZL);
- correctness issues (KAT mismatches, cross-language non-interoperability, edge-length errors, malformed input handling);
- reproducible cryptanalysis results and distinguishers.

Versions earlier than v1.1 are not maintained; please reproduce any issue on the latest tag.

## What to report

Welcome reports of:

1. **Implementation vulnerabilities**: memory safety, input validation, error paths, dependency issues, access control of the local `webtest` server, etc.;
2. **Correctness defects**: mismatch with `kat.json`, mismatch with the spec, Python/Java output differences;
3. **Cryptanalysis results**: distinguishers, key recovery, tag forgery, collisions/preimages, invariant subspaces, weak keys, related-key attacks, algebraic structure, etc.;
4. **Documentation/specification errors**.

Do not submit real keys, real ciphertexts, personal data, or other sensitive material. Use synthetic data and a minimal reproduction.

## How to report

- General issues: open a GitHub **Issue** and include, where possible:
  - version/tag and environment (Python/Java version);
  - a minimal reproduction script or command;
  - expected vs. actual output;
  - for cryptanalysis: attack model, complexity estimate, scripts, and raw results.
- If the details are sensitive (e.g., an implementation security issue): prefer GitHub **Private vulnerability reporting** for the repository. If that is not enabled, open an Issue without exploitation details and say that private contact is needed.
- This is a volunteer research project: there is no guaranteed response time, bounty, or embargo. Valid reports will be recorded and acknowledged if you wish.

## Known design boundaries (not bugs)

- **Nonce reuse**: repeating a nonce under the same key immediately causes keystream reuse and breaks confidentiality (see `nonce_reuse_poc` in `cryptanalysis/results.json`).
- **JZL-512 is not nonce-misuse resistant**.
- **The optional key-commitment wrapper only addresses multi-key ambiguity for receivers**; it does not fix nonce reuse.
- **No side-channel resistance is claimed**: the Python implementation is not constant-time; the Java implementation uses fixed loops and bit operations but has not been side-channel tested.
- **No independent cryptanalysis has been performed**: see `cryptanalysis/REPORT.md`.

## How to use it safely

If the goal is to actually protect data, use standard algorithms with years of public review (AES-GCM, ChaCha20-Poly1305, SHA-2/SHA-3 families) and mature libraries. This repository is suitable for teaching, research, CTFs, and public discussion.
