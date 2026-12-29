# Canonical Execution Receipt Specification (v1.0.0 — Pure PQ / ML-DSA-65)

- **Issue**: `zoo-apps/papers#7` (`HIP-1352` — *Thinking Chains: proof-carrying research execution (canonical receipt)*)
- **Prior Review**: Supersedes the classical-signature draft closed in `#25` by enforcing strict **FIPS 204 ML-DSA-65 only** attestation (zero Ed25519, ECDSA, secp256k1, RSA, or BLS signatures).
- **Status**: Reference Specification v1.0.0
- **License**: Apache-2.0
- **Alignment**: `thinking-chains/thinking-chains.tex` (Law of Cognition, Definition 1 PoT receipt, Artifact Calculus §6, Table 1 execution modes, §12 post-quantum finality, §14 bare-quorum subsidy rule, `sections/15-constitutional-rules.tex`).

## 1. Scope & Non-Goals

A Canonical Execution Receipt records **public evidence and execution traces only** for accountable, useful computational work. It explicitly **forbids** private internal model chain-of-thought (`private_cot`, `hidden_reasoning`, `internal_thoughts`, `raw_cot`, `chain_of_thought_private`, or `opaque_cot_blob: true`).

An attestation alone **does not** establish scientific merit, truth of prose, or authority to execute settlement or governance changes. Verification separates three normative verdicts plus a distinct settlement authorization flag:

| Verdict | Meaning |
| --- | --- |
| `VERIFIED` | Structurally canonical, policy-compliant, provenance/hash-verified, ML-DSA-65 attested, public evidence present, and all replayable checks match. |
| `REJECTED` | Tampered payload/hash/provenance, forbidden classical signature scheme, invalid ML-DSA-65 signature or context, self-attestation, unauthorized profile/model/tool, private CoT, constitutional violation, duplicate nonce, broken artifact chain, evidence hash mismatch, or **validly signed receipt whose declared output contradicts deterministic replay (`ERR_REPLAY_OUTPUT_MISMATCH`)**. |
| `UNVERIFIED` | Well-formed and policy-compliant receipt missing verifier attestations (`ERR_MISSING_ATTESTATION`), missing public evidence (`ERR_MISSING_EVIDENCE`), missing replay check in `deterministic_inference` mode (`ERR_MISSING_REPLAY_CHECK`), unknown check kernel (`ERR_UNKNOWN_CHECK_KERNEL`), or below `min_attestations` (`ERR_INSUFFICIENT_ATTESTATIONS`). |

`settlement_authorized` is evaluated independently after `VERIFIED`: bare-quorum or subjective modes (`quorum_inference`, `subjective_node_cognition`) may authorize `demand_fee` or `research_grant`, **never** `subsidy` (`ERR_BARE_QUORUM_SUBSIDY`), matching `thinking-chains.tex` §14.

## 2. Cryptographic Profile (Strict Post-Quantum Only)

- **Signature Algorithm**: **ML-DSA-65** (NIST FIPS 204, Category 3) exclusively.
  - Public key size: `1,952` raw bytes (`2,604` canonical base64 chars).
  - Secret key size: `4,032` raw bytes.
  - Signature size: `3,309` raw bytes (`4,412` canonical base64 chars).
- **Domain / Context Separation**:
  - Receipt hash domain: `RECEIPT_DOMAIN = "zoo.thinking-chains.receipt.v1"`.
  - FIPS 204 pure ML-DSA context string: `ctx = UTF8("zoo.thinking-chains.receipt.v1")` (length 30 bytes, encoded inside `M' = 0x00 || len(ctx) || ctx || msg`).
  - Signed message: `msg = UTF8(RECEIPT_DOMAIN) || 0x00 || bytes(canonical_receipt_hash)`.
- **Rejected Algorithms**: Any `signature_scheme != "ML-DSA-65"` (including `Ed25519`, `ECDSA-P256`, `secp256k1`, `RSA-PSS-2048`, `BLS`, `none`) immediately returns `REJECTED` / `ERR_FORBIDDEN_SIGNATURE_SCHEME`.
- **Canonical Encoding**: Strict **RFC 8785 (JCS)** UTF-8 encoding with UTF-16 code-unit key sorting and integer-only identity fields (IEEE-754 safe integer range `[-9007199254740991, 9007199254740991]`; floats, `NaN`, `Infinity`, and lone surrogates are rejected). The Python parser (`loads_strict`) additionally rejects duplicate JSON object keys.

## 3. Provenance Root & Canonical Receipt Hash

1. **Provenance Root (`provenance_root`)**: Domain-separated RFC 6962 SHA-256 Merkle tree (`leaf = SHA256(0x00 || payload)`, `node = SHA256(0x01 || left || right)`, odd node promoted unchanged) over 5 canonical JCS leaves in fixed order:
   - Leaf 0: `JCS(body.inputs)`
   - Leaf 1: `JCS(body.authorized_tools)`
   - Leaf 2: `JCS(body.public_evidence)`
   - Leaf 3: `JCS(body.verifiable_checks)`
   - Leaf 4: `JCS(body.result)`
2. **Canonical Receipt Hash (`canonical_receipt_hash`)**:
   - `SHA256(UTF8("zoo.thinking-chains.receipt.v1") || 0x00 || JCS({ ...body, provenance_root }))` as 64 lowercase hex characters.
3. **Intermediate Artifact Chain**: `body.intermediate_artifacts[0].prev_hash` MUST be `"0"*64`, and each subsequent entry `i` MUST link `prev_hash == artifacts[i-1].sha256`.

## 4. Constitutional & Policy Verification Order

Both reference verifiers (`python/` and `js/`) evaluate predicates in the identical deterministic order:

1. Structural check & recursive private-CoT prohibition (`ERR_MALFORMED_RECEIPT`, `ERR_PRIVATE_COT_FORBIDDEN`).
2. Schema version (`"1.0.0"`), required fields, execution mode allowlist.
3. Strict JCS canonicalization, `provenance_root`, and `canonical_receipt_hash`.
4. Constitutional governance scope: `requested_governance_action` ∈ `{"", "none", "recommend", "flag_conflict", "estimate_value", "prepare_plan"}` (`ERR_CONSTITUTIONAL_FORBIDDEN_ACTION`).
5. Execution profile and `model_id@model_version` registry allowlist (`ERR_UNAUTHORIZED_PROFILE`).
6. Tool allowlist: every `tools_used[i].name` MUST appear in both `body.authorized_tools` and `registry.allowed_tools` (`ERR_UNAUTHORIZED_TOOL`).
7. Claimed provenance root and receipt hash equality (`ERR_PROVENANCE_ROOT_MISMATCH`, `ERR_RECEIPT_HASH_MISMATCH`).
8. Intermediate artifact `prev_hash` chain linkage (`ERR_ARTIFACT_CHAIN_BROKEN`).
9. Nonce replay detection (`ERR_DUPLICATE_NONCE`).
10. Attestation verification: non-empty (`ERR_MISSING_ATTESTATION`), `signature_scheme == "ML-DSA-65"` (`ERR_FORBIDDEN_SIGNATURE_SCHEME`), no self-attestation (`executor_id != verifier_id`, `ERR_SELF_ATTESTATION`), registered verifier & matching public key, exact ML-DSA-65 byte lengths, context equality, and FIPS 204 `Verify`.
11. Public evidence presence (`ERR_MISSING_EVIDENCE`) and inline `evidence_blobs` SHA-256 validation when supplied (`ERR_EVIDENCE_HASH_MISMATCH`).
12. Deterministic replay verification via bounded safe kernels (`sum_int`, `weighted_score_bps`, `threshold_count`, `linear_reward_int`; zero `eval`/`exec`). Contradiction yields `REJECTED / ERR_REPLAY_OUTPUT_MISMATCH` even under a valid ML-DSA-65 signature.
13. Minimum unique valid attestations (`ERR_INSUFFICIENT_ATTESTATIONS`) and independent settlement authorization check (`ERR_BARE_QUORUM_SUBSIDY` when bare quorum claims `subsidy`).

## 5. Known Implementation Note

- `python/canonical_receipt/ml_dsa_65.py` is a pure-stdlib reference implementation for zero-dependency auditability; it is **not** constant-time hardened against timing or power side-channel attacks.
- `js/cli.mjs` uses standard `JSON.parse` (which silently keeps the last duplicate key on malformed input files); production ingestion gates should enforce duplicate-key rejection before parsing (as implemented in Python `loads_strict`).
