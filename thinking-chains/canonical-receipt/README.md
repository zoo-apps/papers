# Canonical Execution Receipt (`zoo-apps/papers#7`, Pure PQ / ML-DSA-65)

Portable, strictly post-quantum (**FIPS 204 ML-DSA-65 only**) canonical execution receipt specification, JSON Schema, grounded 100-job fixture, 24-case adversarial suite, and two independent reference verifiers for **`zoo-apps/papers#7` (HIP-1352: Thinking Chains)**.

- **License**: Apache-2.0
- **Cryptographic Policy**: **ML-DSA-65 only** (`pk = 1,952 B`, `sig = 3,309 B`, context `zoo.thinking-chains.receipt.v1`). Classical signatures (`Ed25519`, `ECDSA`, `secp256k1`, `RSA`, etc.) are rejected outright.
- **Implementations**:
  - `python/`: Zero-dependency pure Python 3.11+ stdlib (`ml_dsa_65.py`, `jcs.py`, `merkle.py`, `verifier.py`, `cli.py`).
  - `js/`: Independent Node.js ESM verifier using audited **`@noble/post-quantum` `0.8.1`** (MIT).
- **Synthetic Keys Notice**: All keys in `fixtures/registry.v1.json` and `fixtures/mldsa65_parity_vectors.v1.json` are deterministic synthetic test keys derived from `--seed 1352`. Never use them in production.

## Layout

```text
thinking-chains/canonical-receipt/
├── README.md                              # Overview & quickstart
├── SPEC.md                                # Versioned specification (v1.0.0)
├── BENCHMARK.md                           # Measured parity, throughput, overhead & unproven gaps
├── results.json                           # Machine-readable benchmark & parity results
├── schema/
│   └── canonical-receipt.v1.schema.json   # JSON Schema Draft 2020-12
├── fixtures/
│   ├── generate_fixtures.py               # Deterministic generator (--seed 1352)
│   ├── registry.v1.json                   # Allowed profiles, models, tools & test verifier keys
│   ├── jobs_100.v1.json                   # 100 ML-DSA-65 signed research-job receipts
│   ├── adversarial.v1.json                # 24 adversarial / constitutional / boundary cases
│   └── mldsa65_parity_vectors.v1.json     # 3 FIPS 204 ML-DSA-65 cross-runtime vectors
├── python/
│   ├── canonical_receipt/                 # Pure-stdlib Python verifier & FIPS 204 ML-DSA-65
│   └── tests/test_canonical_receipt.py    # Unittest suite (7 suites incl. 24 adversarial subtests)
└── js/
    ├── package.json                       # Declares @noble/post-quantum 0.8.1
    ├── jcs.mjs                            # Strict RFC 8785 JCS serializer
    ├── merkle.mjs                         # RFC 6962 SHA-256 Merkle tree
    ├── verifier.mjs                       # Independent verifier
    └── cli.mjs                            # CLI (verify / verify-batch / benchmark)
```

## Quickstart & Verification

```bash
cd thinking-chains/canonical-receipt

# 1. Python unittest suite (zero external pip dependencies)
(cd python && python -m unittest discover -s tests -v)

# 2. Python batch benchmark (100 jobs)
PYTHONPATH=python python -m canonical_receipt.cli benchmark \
  --registry fixtures/registry.v1.json \
  --fixtures fixtures/jobs_100.v1.json \
  --out /tmp/py_report_100.json

# 3. Node.js verifier (requires npm install in js/)
(cd js && npm install && node cli.mjs benchmark \
  --registry ../fixtures/registry.v1.json \
  --fixtures ../fixtures/jobs_100.v1.json \
  --out /tmp/node_report_100.json)
```

## Key Verified Results (`--seed 1352`)

- **FIPS 204 ML-DSA-65 parity**: `3 / 3` bit-identical (`pk`, `sk`, `sig`, `verify`) between pure-stdlib Python and `@noble/post-quantum 0.8.1`.
- **100-job batch parity**: `100 / 100` bit-identical (`provenance_root`, `canonical_receipt_hash`, `verdict`, `code`, `settlement_authorized`).
- **Adversarial suite parity**: `24 / 24` bit-identical across Python and Node.js.
- **Throughput**: Python `691.353 ms` (`144.64 jobs/s`) vs Node.js `58.761 ms` (`1,701.81 jobs/s`, `11.77×` faster).
- **PQ wire overhead**: Mean body `2,269.3 B` vs mean full receipt `9,761.6 B` (`4.30×` ratio due to inline base64 `pk` + `sig`).
