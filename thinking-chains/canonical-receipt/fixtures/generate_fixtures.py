# SPDX-License-Identifier: Apache-2.0
"""Deterministic fixture generator (--seed 1352) for Zoo Thinking Chains #7.

Generates 100 synthetic research-job receipts grounded in real .tex files from
`zoo-apps/papers`, 24 adversarial receipts covering every verification and
constitutional boundary, and 3 FIPS 204 ML-DSA-65 cross-runtime parity vectors.
All keys are deterministic SYNTHETIC test keys — NEVER use for production.
"""

from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import random
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
REPO_ROOT = ROOT.parent.parent
sys.path.insert(0, str(ROOT / "python"))

from canonical_receipt import (
    DEFAULT_CONTEXT,
    RECEIPT_DOMAIN,
    canonical_receipt_hash,
    compute_provenance_root,
    keygen,
    sign,
)
from canonical_receipt.verifier import GENESIS_HASH, run_deterministic_kernel, signing_message

MODES = [
    "deterministic_inference",
    "attested_confidential_inference",
    "quorum_inference",
    "subjective_node_cognition",
]
ALLOWED_PROFILES = [
    "zoo-int8-det-v1",
    "zoo-tee-confidential-v1",
    "zoo-quorum-public-v1",
    "zoo-subjective-review-v1",
]
ALLOWED_MODELS = [
    "zen6-int8@2026.12",
    "zen7-report@2026.12",
    "zen8-adaptive@2026.12",
    "zen5-coder-int8@2026.12",
]
ALLOWED_TOOLS = [
    "sha256_digest",
    "latex_section_reader",
    "rational_calc",
    "merkle_builder",
    "corpus_lookup",
]
VERIFIER_IDS = ["verifier-alpha", "verifier-beta", "verifier-gamma"]


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _det_seed(label: str, seed: int) -> bytes:
    return hashlib.sha256(f"zoo.tc.test-seed.v1|{seed}|{label}".encode("utf-8")).digest()


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _discover_papers(limit: int = 25) -> List[Tuple[str, str]]:
    candidates = sorted(
        p for p in REPO_ROOT.glob("*/*.tex")
        if p.is_file() and not p.name.startswith(".")
    )
    out: List[Tuple[str, str]] = []
    for p in candidates[:limit]:
        rel = p.relative_to(REPO_ROOT).as_posix()
        digest = _sha256_hex(p.read_bytes())
        out.append((rel, digest))
    if not out:
        raise RuntimeError(f"No .tex files found under {REPO_ROOT}")
    return out


def _sign_receipt(
    body: Dict[str, Any],
    verifier_ids: List[str],
    keys: Dict[str, Tuple[bytes, bytes]],
    *,
    context_str: str = RECEIPT_DOMAIN,
    evidence_blobs: Dict[str, str] | None = None,
) -> Dict[str, Any]:
    prov = compute_provenance_root(body)
    rh = canonical_receipt_hash(body, prov)
    msg = signing_message(rh)
    atts = []
    for vid in verifier_ids:
        pk, sk = keys[vid]
        sig = sign(sk, msg, context=context_str.encode("utf-8"), rnd=bytes(32))
        atts.append(
            {
                "verifier_id": vid,
                "signature_scheme": "ML-DSA-65",
                "context": context_str,
                "public_key_b64": _b64(pk),
                "signature_b64": _b64(sig),
            }
        )
    rec: Dict[str, Any] = {
        "body": body,
        "claimed_provenance_root": prov,
        "claimed_receipt_hash": rh,
        "attestations": atts,
    }
    if evidence_blobs is not None:
        rec["evidence_blobs"] = evidence_blobs
    return rec


def _make_check(idx: int, rng: random.Random) -> Tuple[Dict[str, Any], int]:
    kind = idx % 4
    if kind == 0:
        vals = [rng.randint(10, 500) for _ in range(5)]
        args: Dict[str, Any] = {"values": vals}
        kernel = "sum_int"
    elif kind == 1:
        scores = [rng.randint(5000, 9900) for _ in range(4)]
        weights = [rng.randint(1, 10) for _ in range(4)]
        args = {"scores": scores, "weights": weights}
        kernel = "weighted_score_bps"
    elif kind == 2:
        vals = [rng.randint(0, 100) for _ in range(6)]
        threshold = rng.randint(40, 75)
        args = {"values": vals, "threshold": threshold}
        kernel = "threshold_count"
    else:
        fee = rng.randint(10000, 500000)
        burn_bps = rng.choice([0, 250, 500, 1000])
        share_bps = rng.choice([2500, 5000, 7500, 10000])
        args = {"fee": fee, "burn_bps": burn_bps, "share_bps": share_bps}
        kernel = "linear_reward_int"
    val, err = run_deterministic_kernel(kernel, args)
    assert err is None and val is not None
    return (
        {
            "check_id": f"chk-{idx:03d}",
            "kernel": kernel,
            "args": args,
            "claimed_output": val,
        },
        val,
    )


def _make_body(
    idx: int,
    rng: random.Random,
    papers: List[Tuple[str, str]],
) -> Tuple[Dict[str, Any], Dict[str, str]]:
    mode = MODES[idx % len(MODES)]
    profile_id = ALLOWED_PROFILES[idx % len(ALLOWED_PROFILES)]
    det_class = ["deterministic_int", "attested_tee", "quorum_agreed", "signed_judgment"][idx % 4]
    model_spec = ALLOWED_MODELS[idx % len(ALLOWED_MODELS)]
    model_id, model_version = model_spec.split("@", 1)
    rel_path, doc_sha = papers[idx % len(papers)]
    chk, out_val = _make_check(idx, rng)

    chosen_tools = [ALLOWED_TOOLS[idx % len(ALLOWED_TOOLS)], "sha256_digest"]
    chosen_tools = list(dict.fromkeys(chosen_tools))
    tools_used = [
        {
            "name": t,
            "call_digest": _sha256_hex(f"tool|{idx}|{t}".encode("utf-8")),
            "steps": (idx % 3) + 1,
        }
        for t in chosen_tools
    ]

    step0_sha = _sha256_hex(f"step0|{idx}|{doc_sha}".encode("utf-8"))
    step1_sha = _sha256_hex(f"step1|{idx}|{step0_sha}|{out_val}".encode("utf-8"))

    ev_note = f"public-verification-note job={idx:03d} doc={rel_path} out={out_val}"
    ev_note_sha = _sha256_hex(ev_note.encode("utf-8"))

    claim_type = "subsidy" if mode in ("deterministic_inference", "attested_confidential_inference") and idx % 2 == 0 else "demand_fee"
    body: Dict[str, Any] = {
        "schema_version": "1.0.0",
        "job_id": f"tc-job-{idx:03d}",
        "research_objective": f"Verify deterministic metric {idx:03d} grounded in {rel_path}",
        "execution_mode": mode,
        "nonce": f"nonce-{idx:04d}-{rng.randint(100000, 999999)}",
        "executor_id": f"node-exec-{idx % 7}",
        "model_id": model_id,
        "model_version": model_version,
        "execution_profile": {
            "profile_id": profile_id,
            "quant_format": "int8" if mode == "deterministic_inference" else "bf16",
            "determinism_class": det_class,
            "max_steps": 16,
        },
        "inputs": [
            {
                "id": f"in-{idx:03d}-tex",
                "uri": f"repo://zoo-apps/papers/{rel_path}",
                "sha256": doc_sha,
                "bytes_len": 1000 + idx * 17,
            }
        ],
        "authorized_tools": chosen_tools,
        "tools_used": tools_used,
        "public_evidence": [
            {
                "id": f"ev-{idx:03d}-doc",
                "kind": "tex_source_digest",
                "sha256": doc_sha,
                "corpus_path": rel_path,
            },
            {
                "id": f"ev-{idx:03d}-note",
                "kind": "public_summary_note",
                "sha256": ev_note_sha,
                "corpus_path": f"synthetic/notes/{idx:03d}.txt",
            },
        ],
        "intermediate_artifacts": [
            {
                "step_id": "step-0",
                "kind": "input_hash_commit",
                "sha256": step0_sha,
                "prev_hash": GENESIS_HASH,
            },
            {
                "step_id": "step-1",
                "kind": "kernel_output_commit",
                "sha256": step1_sha,
                "prev_hash": step0_sha,
            },
        ],
        "verifiable_checks": [chk],
        "quality_metrics": {
            "accuracy_bps": 9500 + (idx % 500),
            "latency_ms": 12 + (idx % 40),
            "tokens_used": 128 + (idx * 3),
        },
        "result": {
            "output_sha256": _sha256_hex(f"result|{idx}|{out_val}".encode("utf-8")),
            "output_value": out_val,
            "summary": f"Synthetic grounded check {idx:03d} yielded {out_val}",
        },
        "settlement": {
            "claim_type": claim_type,
            "payer_id": f"payer-{idx % 5}",
            "fee_amount_int": 1000 + idx * 10,
            "currency": "AI-BASE",
            "requested_governance_action": "none",
            "escrow_ref": f"escrow-{idx:04d}",
        },
    }
    return body, {f"ev-{idx:03d}-note": ev_note}


def _build_adversarial(
    base_body: Dict[str, Any],
    keys: Dict[str, Tuple[bytes, bytes]],
    rogue_key: Tuple[bytes, bytes],
) -> List[Dict[str, Any]]:
    cases: List[Dict[str, Any]] = []

    def add(case_id: str, receipt: Dict[str, Any], verdict: str, code: str, settlement_auth: bool = False) -> None:
        cases.append(
            {
                "case_id": case_id,
                "expected_verdict": verdict,
                "expected_code": code,
                "expected_settlement_authorized": settlement_auth,
                "receipt": receipt,
            }
        )

    def fresh_body(tag: str) -> Dict[str, Any]:
        b = copy.deepcopy(base_body)
        b["job_id"] = f"adv-{tag}"
        b["nonce"] = f"adv-nonce-{tag}"
        return b

    # 1. Tampered body after valid signature
    r = _sign_receipt(fresh_body("01-tampered-body"), ["verifier-alpha"], keys)
    r["body"]["result"]["output_value"] += 1
    add("01-tampered-body", r, "REJECTED", "ERR_PROVENANCE_ROOT_MISMATCH")

    # 2. Tampered provenance root (recomputed body hash mismatch caught first)
    r = _sign_receipt(fresh_body("02-bad-prov-root"), ["verifier-alpha"], keys)
    r["claimed_provenance_root"] = "f" * 64
    add("02-bad-prov-root", r, "REJECTED", "ERR_PROVENANCE_ROOT_MISMATCH")

    # 3. Tampered receipt hash
    r = _sign_receipt(fresh_body("03-bad-receipt-hash"), ["verifier-alpha"], keys)
    r["claimed_receipt_hash"] = "a" * 64
    add("03-bad-receipt-hash", r, "REJECTED", "ERR_RECEIPT_HASH_MISMATCH")

    # 4. 1-bit flip inside ML-DSA-65 signature
    r = _sign_receipt(fresh_body("04-sig-bitflip"), ["verifier-alpha"], keys)
    sig_raw = bytearray(base64.b64decode(r["attestations"][0]["signature_b64"]))
    sig_raw[10] ^= 0x01
    r["attestations"][0]["signature_b64"] = _b64(bytes(sig_raw))
    add("04-sig-bitflip", r, "REJECTED", "ERR_INVALID_SIGNATURE")

    # 5–8. Forbidden classical signature schemes (Ed25519, ECDSA, secp256k1, RSA)
    for i, scheme in enumerate(["Ed25519", "ECDSA-P256", "secp256k1", "RSA-PSS-2048"], start=5):
        r = _sign_receipt(fresh_body(f"{i:02d}-forbidden-{scheme}"), ["verifier-alpha"], keys)
        r["attestations"][0]["signature_scheme"] = scheme
        add(f"{i:02d}-forbidden-{scheme}", r, "REJECTED", "ERR_FORBIDDEN_SIGNATURE_SCHEME")

    # 9. Wrong FIPS 204 context string
    r = _sign_receipt(fresh_body("09-wrong-context"), ["verifier-alpha"], keys, context_str="other.domain.v1")
    add("09-wrong-context", r, "REJECTED", "ERR_INVALID_CONTEXT")

    # 10. Truncated signature length
    r = _sign_receipt(fresh_body("10-truncated-sig"), ["verifier-alpha"], keys)
    r["attestations"][0]["signature_b64"] = _b64(b"\x00" * 64)
    add("10-truncated-sig", r, "REJECTED", "ERR_INVALID_KEY_OR_SIG_LENGTH")

    # 11. Unknown verifier
    b = fresh_body("11-unknown-verifier")
    r = _sign_receipt(b, ["verifier-alpha"], keys)
    r["attestations"][0]["verifier_id"] = "verifier-unregistered"
    add("11-unknown-verifier", r, "REJECTED", "ERR_UNKNOWN_VERIFIER")

    # 12. Verifier key mismatch (rogue key claiming registered verifier ID)
    b = fresh_body("12-key-mismatch")
    r = _sign_receipt(b, ["verifier-alpha"], {"verifier-alpha": rogue_key})
    add("12-key-mismatch", r, "REJECTED", "ERR_VERIFIER_KEY_MISMATCH")

    # 13. Self-attestation (executor == verifier)
    b = fresh_body("13-self-attestation")
    b["executor_id"] = "verifier-alpha"
    r = _sign_receipt(b, ["verifier-alpha"], keys)
    add("13-self-attestation", r, "REJECTED", "ERR_SELF_ATTESTATION")

    # 14. Unauthorized execution profile
    b = fresh_body("14-unauthorized-profile")
    b["execution_profile"]["profile_id"] = "rogue-unbounded-fp32"
    r = _sign_receipt(b, ["verifier-alpha"], keys)
    add("14-unauthorized-profile", r, "REJECTED", "ERR_UNAUTHORIZED_PROFILE")

    # 15. Unauthorized model version
    b = fresh_body("15-unauthorized-model")
    b["model_version"] = "9999.99-unapproved"
    r = _sign_receipt(b, ["verifier-alpha"], keys)
    add("15-unauthorized-model", r, "REJECTED", "ERR_UNAUTHORIZED_PROFILE")

    # 16. Unauthorized tool invoked
    b = fresh_body("16-unauthorized-tool")
    b["tools_used"].append({"name": "arbitrary_shell_exec", "call_digest": _sha256_hex(b"shell"), "steps": 1})
    r = _sign_receipt(b, ["verifier-alpha"], keys)
    add("16-unauthorized-tool", r, "REJECTED", "ERR_UNAUTHORIZED_TOOL")

    # 17. Private internal chain-of-thought field embedded
    b = fresh_body("17-private-cot")
    r = _sign_receipt(b, ["verifier-alpha"], keys)
    r["body"]["private_cot"] = "hidden scratchpad reasoning"
    add("17-private-cot", r, "REJECTED", "ERR_PRIVATE_COT_FORBIDDEN")

    # 18. Constitutional forbidden action: AI attempts to authorize treasury spend
    b = fresh_body("18-forbidden-treasury")
    b["settlement"]["requested_governance_action"] = "authorize_treasury"
    r = _sign_receipt(b, ["verifier-alpha"], keys)
    add("18-forbidden-treasury", r, "REJECTED", "ERR_CONSTITUTIONAL_FORBIDDEN_ACTION")

    # 19. Broken intermediate artifact hash chain
    b = fresh_body("19-broken-chain")
    b["intermediate_artifacts"][1]["prev_hash"] = "1" * 64
    r = _sign_receipt(b, ["verifier-alpha"], keys)
    add("19-broken-chain", r, "REJECTED", "ERR_ARTIFACT_CHAIN_BROKEN")

    # 20. VALID ML-DSA-65 signature whose declared output DISAGREES with deterministic replay!
    b = fresh_body("20-signed-replay-mismatch")
    b["verifiable_checks"][0]["claimed_output"] += 999
    r = _sign_receipt(b, ["verifier-alpha"], keys)
    add("20-signed-replay-mismatch", r, "REJECTED", "ERR_REPLAY_OUTPUT_MISMATCH")

    # 21. Missing public evidence -> UNVERIFIED (distinct from REJECTED!)
    b = fresh_body("21-missing-evidence")
    b["public_evidence"] = []
    r = _sign_receipt(b, ["verifier-alpha"], keys)
    add("21-missing-evidence", r, "UNVERIFIED", "ERR_MISSING_EVIDENCE")

    # 22. Missing verifier attestations -> UNVERIFIED
    b = fresh_body("22-missing-attestation")
    r = _sign_receipt(b, [], keys)
    add("22-missing-attestation", r, "UNVERIFIED", "ERR_MISSING_ATTESTATION")

    # 23. Evidence blob digest mismatch -> REJECTED
    b = fresh_body("23-evidence-blob-mismatch")
    r = _sign_receipt(b, ["verifier-alpha"], keys, evidence_blobs={b["public_evidence"][0]["id"]: "tampered blob"})
    add("23-evidence-blob-mismatch", r, "REJECTED", "ERR_EVIDENCE_HASH_MISMATCH")

    # 24. Bare quorum signature claiming subsidy -> VERIFIED structurally, settlement_authorized=False!
    b = fresh_body("24-bare-quorum-subsidy")
    b["execution_mode"] = "quorum_inference"
    b["settlement"]["claim_type"] = "subsidy"
    r = _sign_receipt(b, ["verifier-alpha"], keys)
    add("24-bare-quorum-subsidy", r, "VERIFIED", "OK_RECEIPT_VERIFIED", settlement_auth=False)

    return cases


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, default=1352)
    args = parser.parse_args()

    rng = random.Random(args.seed)
    papers = _discover_papers(limit=25)

    keys: Dict[str, Tuple[bytes, bytes]] = {}
    for vid in VERIFIER_IDS:
        keys[vid] = keygen(_det_seed(vid, args.seed))
    rogue_key = keygen(_det_seed("rogue-attacker", args.seed))

    registry = {
        "schema_version": "1.0.0",
        "registry_id": f"zoo-tc-synthetic-registry-seed-{args.seed}",
        "note": "SYNTHETIC TEST KEYS ONLY — DO NOT USE IN PRODUCTION.",
        "signature_scheme": "ML-DSA-65",
        "min_attestations": 1,
        "allowed_profiles": ALLOWED_PROFILES,
        "allowed_models": ALLOWED_MODELS,
        "allowed_tools": ALLOWED_TOOLS,
        "verifiers": {vid: _b64(keys[vid][0]) for vid in VERIFIER_IDS},
    }

    jobs: List[Dict[str, Any]] = []
    for idx in range(100):
        body, blobs = _make_body(idx, rng, papers)
        vid = VERIFIER_IDS[idx % len(VERIFIER_IDS)]
        jobs.append(_sign_receipt(body, [vid], keys, evidence_blobs=blobs))

    adv_base_body, _ = _make_body(900, random.Random(args.seed + 99), papers)
    adv_cases = _build_adversarial(adv_base_body, keys, rogue_key)

    vectors = []
    for i in range(3):
        v_seed = _det_seed(f"parity-vec-{i}", args.seed)
        v_pk, v_sk = keygen(v_seed)
        v_msg = f"zoo-thinking-chains-fips204-parity-vector-{i}".encode("utf-8")
        v_sig = sign(v_sk, v_msg, context=DEFAULT_CONTEXT, rnd=bytes(32))
        vectors.append(
            {
                "id": f"fips204-mldsa65-vec-{i}",
                "seed_hex": v_seed.hex(),
                "context": RECEIPT_DOMAIN,
                "message_hex": v_msg.hex(),
                "pk_b64": _b64(v_pk),
                "sig_b64": _b64(v_sig),
            }
        )

    (HERE / "registry.v1.json").write_text(json.dumps(registry, indent=2) + "\n", encoding="utf-8")
    (HERE / "jobs_100.v1.json").write_text(json.dumps(jobs, indent=2) + "\n", encoding="utf-8")
    (HERE / "adversarial.v1.json").write_text(json.dumps(adv_cases, indent=2) + "\n", encoding="utf-8")
    (HERE / "mldsa65_parity_vectors.v1.json").write_text(json.dumps(vectors, indent=2) + "\n", encoding="utf-8")

    print(f"Generated registry, 100 jobs, {len(adv_cases)} adversarial cases, and {len(vectors)} ML-DSA-65 vectors (seed={args.seed}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
