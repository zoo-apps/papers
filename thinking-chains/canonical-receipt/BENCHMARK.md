# Benchmark & Research Artifact — Canonical Execution Receipt (`#7`, ML-DSA-65)

- **Seed**: `1352` (`fixtures/generate_fixtures.py --seed 1352`)
- **Corpus Grounding**: 100 synthetic research jobs referencing real `.tex` paths and SHA-256 digests from `zoo-apps/papers` at commit `d8a2103`.
- **Host Environment**: Windows (x64), Python `3.11.9` (pure stdlib ML-DSA-65), Node.js `v26.15.1` (`@noble/post-quantum 0.8.1`).
- **Machine-Readable Report**: [`results.json`](results.json)

## 1. Cross-Runtime Differential Parity

| Check | Result |
| --- | --- |
| FIPS 204 ML-DSA-65 deterministic vectors (`pk`, `sk`, `sig`, `verify`) | **3 / 3** bit-identical |
| 100-job receipt batch (`provenance_root`, `canonical_receipt_hash`, `verdict`, `code`, `settlement_authorized`, `settlement_code`) | **100 / 100** bit-identical (`diffs_100: []`) |
| 24-case adversarial suite (incl. 4 classical schemes, validly signed replay mismatch, missing evidence, private CoT, governance violations) | **24 / 24** bit-identical (`diffs_adv: []`) |
| Sample Job 0 `provenance_root` | `19231485a02b96c3c1158f61579cc1b1b39545f67154ff0d30006bdc4081d1c6` |
| Sample Job 0 `canonical_receipt_hash` | `ee18f5510eac4b13f82121cc6e16850032529197b9510aa69a01aa265dbd53c9` |

## 2. Verification Throughput (100 Real ML-DSA-65 Jobs)

| Runtime | Implementation | Elapsed (ms) | Throughput (jobs/s) | Verified / Rejected / Unverified |
| --- | --- | ---: | ---: | --- |
| Python `3.11.9` | Pure stdlib (`canonical_receipt.ml_dsa_65`) | `691.353` | `144.64` | `100 / 0 / 0` (`100` settlement authorized) |
| Node.js `v26.15.1` | `@noble/post-quantum 0.8.1` (`ml_dsa65`) | `58.761` | `1,701.81` | `100 / 0 / 0` (`100` settlement authorized) |

## 3. Honest Negative Regimes & Overhead Analysis

1. **Pure-Python vs Node.js runtime gap (`11.77×`)**: Interpreting NTT polynomial arithmetic in CPython takes `6.91 ms/receipt` vs `0.59 ms/receipt` in V8 + `@noble/post-quantum`. Pure-Python is suited for auditing, test vectors, and reference clarity—not high-throughput validator consensus loops.
2. **ML-DSA-65 wire overhead on compact JSON receipts (`4.30×`)**:
   - Mean receipt body: **`2,269.3` bytes**
   - Mean full receipt (incl. inline base64 `public_key` + `signature` + metadata): **`9,761.6` bytes**
   - Raw ML-DSA-65 sizes: `pk = 1,952 B`, `sig = 3,309 B` (base64: `2,604` + `4,412` = `7,016` chars).
   - Implication: shipping full `public_key_b64` inside every attestation accounts for ~`26.7%` of wire size (`2,604 / 9,761.6`). Production transports should resolve registered verifier public keys by `verifier_id` / key-digest commitment and transmit only the signature (plus binary encoding instead of base64) on the wire.
3. **JSON duplicate-key handling asymmetry**: Python's `loads_strict` rejects duplicate JSON object keys before verification; Node.js `cli.mjs` uses built-in `JSON.parse` which silently retains the last key. Production ingestion should run a strict duplicate-key-rejecting tokenizer before passing objects to `verifyReceipt`.

## 4. What Remains Unproven

1. **Side-channel resistance**: `python/canonical_receipt/ml_dsa_65.py` is **not** constant-time hardened against timing, cache, or power side-channel attacks; production signing must use an audited constant-time FIPS 204 library.
2. **Hardware/TEE attestation quotes**: `attested_confidential_inference` fixtures validate policy shape and ML-DSA-65 signatures, not real NVIDIA/AMD/SGX remote-attestation quote chains.
3. **zkML / P3Q STARK proofs**: No post-quantum proof system (e.g., FRI/STARK) is integrated; deterministic replay currently covers four bounded integer kernels only (`sum_int`, `weighted_score_bps`, `threshold_count`, `linear_reward_int`).
4. **On-chain settlement & slashing**: Nonce replay protection is demonstrated in memory (`seen_nonces`); persistent ledger finality, escrow locking, and equivocation slashing are outside this reference verifier.
5. **Scientific validity vs structural integrity**: A `VERIFIED` receipt proves canonical integrity, policy adherence, valid ML-DSA-65 attestation, and deterministic kernel replay—not that an underlying scientific hypothesis is true or that human peer review agrees.
6. **External hardware/OS coverage**: Benchmarks were collected on a single Windows host without Linux/ARM64/Go/Rust measurements.
