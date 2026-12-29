# SPDX-License-Identifier: Apache-2.0
"""Canonical Execution Receipt verifier (v1.0.0) — strictly FIPS 204 ML-DSA-65."""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from .jcs import CanonicalJSONError, canonicalize
from .merkle import merkle_root
from .ml_dsa_65 import PK_BYTES, SIG_BYTES, verify as mldsa65_verify

SCHEMA_VERSION = "1.0.0"
RECEIPT_DOMAIN = "zoo.thinking-chains.receipt.v1"
DEFAULT_CONTEXT = b"zoo.thinking-chains.receipt.v1"
ALLOWED_SIGNATURE_SCHEME = "ML-DSA-65"
GENESIS_HASH = "0" * 64
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

VERDICT_VERIFIED = "VERIFIED"
VERDICT_REJECTED = "REJECTED"
VERDICT_UNVERIFIED = "UNVERIFIED"

ALLOWED_MODES = {
    "deterministic_inference",
    "subjective_node_cognition",
    "quorum_inference",
    "attested_confidential_inference",
}
PROVABLE_SUBSIDY_MODES = {
    "deterministic_inference",
    "attested_confidential_inference",
}
ALLOWED_CLAIM_TYPES = {"demand_fee", "subsidy", "research_grant", "none"}
ALLOWED_GOV_ACTIONS = {
    "",
    "none",
    "recommend",
    "flag_conflict",
    "estimate_value",
    "prepare_plan",
}
FORBIDDEN_COT_KEYS = {
    "private_cot",
    "hidden_reasoning",
    "internal_thoughts",
    "raw_cot",
    "chain_of_thought_private",
}
REQUIRED_BODY_KEYS = (
    "schema_version",
    "job_id",
    "research_objective",
    "execution_mode",
    "nonce",
    "executor_id",
    "model_id",
    "model_version",
    "execution_profile",
    "inputs",
    "authorized_tools",
    "tools_used",
    "public_evidence",
    "intermediate_artifacts",
    "verifiable_checks",
    "quality_metrics",
    "result",
    "settlement",
)


def _contains_private_cot(obj: Any) -> bool:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in FORBIDDEN_COT_KEYS:
                return True
            if k == "opaque_cot_blob" and v is True:
                return True
            if _contains_private_cot(v):
                return True
    elif isinstance(obj, list):
        return any(_contains_private_cot(item) for item in obj)
    return False


def _is_hex64(s: Any) -> bool:
    return isinstance(s, str) and bool(HEX64_RE.match(s))


def _decode_b64_strict(s: Any) -> Optional[bytes]:
    if not isinstance(s, str) or not s:
        return None
    try:
        raw = base64.b64decode(s, validate=True)
    except Exception:
        return None
    return raw


def compute_provenance_root(body: Dict[str, Any]) -> str:
    """RFC 6962 SHA-256 Merkle root over the 5 canonical receipt provenance sections."""
    leaves = [
        canonicalize(body["inputs"]),
        canonicalize(body["authorized_tools"]),
        canonicalize(body["public_evidence"]),
        canonicalize(body["verifiable_checks"]),
        canonicalize(body["result"]),
    ]
    return merkle_root(leaves)


def canonical_receipt_hash(body: Dict[str, Any], provenance_root: Optional[str] = None) -> str:
    """Domain-separated SHA-256 hash over JCS(body + provenance_root)."""
    prov = compute_provenance_root(body) if provenance_root is None else provenance_root
    core = dict(body)
    core["provenance_root"] = prov
    payload = RECEIPT_DOMAIN.encode("utf-8") + b"\x00" + canonicalize(core)
    return hashlib.sha256(payload).hexdigest()


def signing_message(receipt_hash_hex: str) -> bytes:
    return RECEIPT_DOMAIN.encode("utf-8") + b"\x00" + bytes.fromhex(receipt_hash_hex)


def run_deterministic_kernel(kernel: str, args: Dict[str, Any]) -> Tuple[Optional[int], Optional[str]]:
    """Pure, bounded deterministic kernels (zero eval/exec)."""
    if not isinstance(args, dict):
        return None, "ERR_INVALID_CHECK_ARGS"

    if kernel == "sum_int":
        vals = args.get("values")
        if not isinstance(vals, list) or not vals or not all(isinstance(v, int) and not isinstance(v, bool) for v in vals):
            return None, "ERR_INVALID_CHECK_ARGS"
        return sum(vals), None

    if kernel == "weighted_score_bps":
        scores = args.get("scores")
        weights = args.get("weights")
        if (
            not isinstance(scores, list)
            or not isinstance(weights, list)
            or not scores
            or len(scores) != len(weights)
            or not all(isinstance(v, int) and not isinstance(v, bool) for v in scores)
            or not all(isinstance(v, int) and not isinstance(v, bool) and v >= 0 for v in weights)
        ):
            return None, "ERR_INVALID_CHECK_ARGS"
        total_w = sum(weights)
        if total_w <= 0:
            return None, "ERR_INVALID_CHECK_ARGS"
        return sum(s * w for s, w in zip(scores, weights)) // total_w, None

    if kernel == "threshold_count":
        vals = args.get("values")
        threshold = args.get("threshold")
        if (
            not isinstance(vals, list)
            or not isinstance(threshold, int)
            or isinstance(threshold, bool)
            or not all(isinstance(v, int) and not isinstance(v, bool) for v in vals)
        ):
            return None, "ERR_INVALID_CHECK_ARGS"
        return sum(1 for v in vals if v >= threshold), None

    if kernel == "linear_reward_int":
        fee = args.get("fee")
        burn_bps = args.get("burn_bps")
        share_bps = args.get("share_bps")
        if (
            not all(isinstance(v, int) and not isinstance(v, bool) for v in (fee, burn_bps, share_bps))
            or fee < 0
            or not (0 <= burn_bps <= 10000)
            or not (0 <= share_bps <= 10000)
        ):
            return None, "ERR_INVALID_CHECK_ARGS"
        net = (fee * (10000 - burn_bps)) // 10000
        return (net * share_bps) // 10000, None

    return None, "ERR_UNKNOWN_CHECK_KERNEL"


def _result(
    job_id: str,
    verdict: str,
    code: str,
    detail: str,
    *,
    provenance_root: str = "",
    receipt_hash: str = "",
    settlement_authorized: bool = False,
    settlement_code: str = "NONE",
    valid_attestations: int = 0,
) -> Dict[str, Any]:
    return {
        "job_id": job_id,
        "verdict": verdict,
        "code": code,
        "detail": detail,
        "provenance_root": provenance_root,
        "canonical_receipt_hash": receipt_hash,
        "settlement_authorized": settlement_authorized,
        "settlement_code": settlement_code,
        "valid_attestations": valid_attestations,
    }


def verify_receipt(
    receipt: Dict[str, Any],
    registry: Dict[str, Any],
    seen_nonces: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """Deterministically verify a canonical execution receipt against `registry`."""
    if not isinstance(receipt, dict):
        return _result("", VERDICT_REJECTED, "ERR_MALFORMED_RECEIPT", "receipt must be a JSON object")

    body = receipt.get("body")
    if not isinstance(body, dict):
        return _result("", VERDICT_REJECTED, "ERR_MALFORMED_RECEIPT", "missing receipt body object")

    job_id = str(body.get("job_id", ""))

    # 1. Private internal CoT prohibition (anywhere in receipt)
    if _contains_private_cot(receipt):
        return _result(job_id, VERDICT_REJECTED, "ERR_PRIVATE_COT_FORBIDDEN", "private/opaque chain-of-thought fields are forbidden")

    # Required body fields
    missing = [k for k in REQUIRED_BODY_KEYS if k not in body]
    if missing:
        return _result(job_id, VERDICT_REJECTED, "ERR_MALFORMED_RECEIPT", f"missing body fields: {', '.join(missing)}")

    if body["schema_version"] != SCHEMA_VERSION:
        return _result(job_id, VERDICT_REJECTED, "ERR_UNSUPPORTED_SCHEMA_VERSION", f"expected {SCHEMA_VERSION}")

    for sfield in ("job_id", "research_objective", "nonce", "executor_id", "model_id", "model_version"):
        if not isinstance(body[sfield], str) or not body[sfield].strip():
            return _result(job_id, VERDICT_REJECTED, "ERR_MALFORMED_RECEIPT", f"field {sfield} must be a non-empty string")

    if body["execution_mode"] not in ALLOWED_MODES:
        return _result(job_id, VERDICT_REJECTED, "ERR_UNAUTHORIZED_PROFILE", f"unknown execution_mode {body['execution_mode']!r}")

    # 2. Strict RFC 8785 integer-only canonicalization + provenance/hash computation
    try:
        prov_root = compute_provenance_root(body)
        rec_hash = canonical_receipt_hash(body, prov_root)
    except CanonicalJSONError as exc:
        return _result(job_id, VERDICT_REJECTED, "ERR_CANONICALIZATION_FAILED", str(exc))

    # 3. Constitutional governance boundary
    settlement = body["settlement"]
    if not isinstance(settlement, dict):
        return _result(job_id, VERDICT_REJECTED, "ERR_MALFORMED_RECEIPT", "settlement must be an object", provenance_root=prov_root, receipt_hash=rec_hash)
    gov_action = settlement.get("requested_governance_action", "none")
    if gov_action not in ALLOWED_GOV_ACTIONS:
        return _result(
            job_id,
            VERDICT_REJECTED,
            "ERR_CONSTITUTIONAL_FORBIDDEN_ACTION",
            f"forbidden governance action {gov_action!r}",
            provenance_root=prov_root,
            receipt_hash=rec_hash,
        )
    claim_type = settlement.get("claim_type", "none")
    if claim_type not in ALLOWED_CLAIM_TYPES:
        return _result(job_id, VERDICT_REJECTED, "ERR_MALFORMED_RECEIPT", f"unknown claim_type {claim_type!r}", provenance_root=prov_root, receipt_hash=rec_hash)

    # 4. Authorized model & execution profile check
    profile = body["execution_profile"]
    if not isinstance(profile, dict):
        return _result(job_id, VERDICT_REJECTED, "ERR_UNAUTHORIZED_PROFILE", "execution_profile must be an object", provenance_root=prov_root, receipt_hash=rec_hash)
    profile_id = profile.get("profile_id", "")
    model_key = f"{body['model_id']}@{body['model_version']}"
    allowed_profiles = set(registry.get("allowed_profiles", []))
    allowed_models = set(registry.get("allowed_models", []))
    if profile_id not in allowed_profiles or model_key not in allowed_models:
        return _result(
            job_id,
            VERDICT_REJECTED,
            "ERR_UNAUTHORIZED_PROFILE",
            f"profile {profile_id!r} or model {model_key!r} is not in registry allowlist",
            provenance_root=prov_root,
            receipt_hash=rec_hash,
        )

    # 5. Authorized tools check
    declared_tools = body["authorized_tools"]
    tools_used = body["tools_used"]
    if not isinstance(declared_tools, list) or not isinstance(tools_used, list):
        return _result(job_id, VERDICT_REJECTED, "ERR_MALFORMED_RECEIPT", "tools fields must be arrays", provenance_root=prov_root, receipt_hash=rec_hash)
    registry_tools = set(registry.get("allowed_tools", []))
    declared_set = set(declared_tools)
    for t in tools_used:
        if not isinstance(t, dict) or not isinstance(t.get("name"), str) or not _is_hex64(t.get("call_digest")):
            return _result(job_id, VERDICT_REJECTED, "ERR_MALFORMED_RECEIPT", "invalid tools_used entry", provenance_root=prov_root, receipt_hash=rec_hash)
        tname = t["name"]
        if tname not in declared_set or tname not in registry_tools:
            return _result(
                job_id,
                VERDICT_REJECTED,
                "ERR_UNAUTHORIZED_TOOL",
                f"tool {tname!r} is not authorized",
                provenance_root=prov_root,
                receipt_hash=rec_hash,
            )

    # 6. Declared provenance root & receipt hash verification
    claimed_prov = receipt.get("claimed_provenance_root")
    if claimed_prov is not None and claimed_prov != prov_root:
        return _result(
            job_id,
            VERDICT_REJECTED,
            "ERR_PROVENANCE_ROOT_MISMATCH",
            f"claimed {claimed_prov} != computed {prov_root}",
            provenance_root=prov_root,
            receipt_hash=rec_hash,
        )
    claimed_hash = receipt.get("claimed_receipt_hash")
    if claimed_hash is not None and claimed_hash != rec_hash:
        return _result(
            job_id,
            VERDICT_REJECTED,
            "ERR_RECEIPT_HASH_MISMATCH",
            f"claimed {claimed_hash} != computed {rec_hash}",
            provenance_root=prov_root,
            receipt_hash=rec_hash,
        )

    # 7. Intermediate public artifact hash-chain linkage
    artifacts = body["intermediate_artifacts"]
    if not isinstance(artifacts, list):
        return _result(job_id, VERDICT_REJECTED, "ERR_MALFORMED_RECEIPT", "intermediate_artifacts must be an array", provenance_root=prov_root, receipt_hash=rec_hash)
    prev = GENESIS_HASH
    for art in artifacts:
        if not isinstance(art, dict) or not _is_hex64(art.get("sha256")) or not _is_hex64(art.get("prev_hash")):
            return _result(job_id, VERDICT_REJECTED, "ERR_ARTIFACT_CHAIN_BROKEN", "invalid artifact digest format", provenance_root=prov_root, receipt_hash=rec_hash)
        if art["prev_hash"] != prev:
            return _result(job_id, VERDICT_REJECTED, "ERR_ARTIFACT_CHAIN_BROKEN", "prev_hash does not link to prior artifact", provenance_root=prov_root, receipt_hash=rec_hash)
        prev = art["sha256"]

    # 8. Replay nonce protection
    nonce = body["nonce"]
    if seen_nonces is not None and nonce in seen_nonces:
        return _result(job_id, VERDICT_REJECTED, "ERR_DUPLICATE_NONCE", f"nonce {nonce!r} already used", provenance_root=prov_root, receipt_hash=rec_hash)

    # 9. ML-DSA-65-only verifier attestation checks
    attestations = receipt.get("attestations")
    if not isinstance(attestations, list) or len(attestations) == 0:
        return _result(job_id, VERDICT_UNVERIFIED, "ERR_MISSING_ATTESTATION", "no verifier attestations present", provenance_root=prov_root, receipt_hash=rec_hash)

    verifiers_map = registry.get("verifiers", {})
    msg = signing_message(rec_hash)
    valid_verifiers: Set[str] = set()
    for att in attestations:
        if not isinstance(att, dict):
            return _result(job_id, VERDICT_REJECTED, "ERR_MALFORMED_ATTESTATION", "attestation must be an object", provenance_root=prov_root, receipt_hash=rec_hash)
        scheme = att.get("signature_scheme")
        if scheme != ALLOWED_SIGNATURE_SCHEME:
            return _result(
                job_id,
                VERDICT_REJECTED,
                "ERR_FORBIDDEN_SIGNATURE_SCHEME",
                f"signature_scheme {scheme!r} rejected; only FIPS 204 ML-DSA-65 is permitted",
                provenance_root=prov_root,
                receipt_hash=rec_hash,
            )
        vid = att.get("verifier_id", "")
        if not isinstance(vid, str) or not vid:
            return _result(job_id, VERDICT_REJECTED, "ERR_MALFORMED_ATTESTATION", "missing verifier_id", provenance_root=prov_root, receipt_hash=rec_hash)
        if vid == body["executor_id"]:
            return _result(job_id, VERDICT_REJECTED, "ERR_SELF_ATTESTATION", "executor cannot self-attest its own receipt", provenance_root=prov_root, receipt_hash=rec_hash)
        reg_pk_b64 = verifiers_map.get(vid)
        if not isinstance(reg_pk_b64, str):
            return _result(job_id, VERDICT_REJECTED, "ERR_UNKNOWN_VERIFIER", f"unknown verifier {vid!r}", provenance_root=prov_root, receipt_hash=rec_hash)
        att_pk_b64 = att.get("public_key_b64")
        if att_pk_b64 != reg_pk_b64:
            return _result(job_id, VERDICT_REJECTED, "ERR_VERIFIER_KEY_MISMATCH", f"public key mismatch for verifier {vid!r}", provenance_root=prov_root, receipt_hash=rec_hash)
        pk_bytes = _decode_b64_strict(att_pk_b64)
        sig_bytes = _decode_b64_strict(att.get("signature_b64"))
        if pk_bytes is None or sig_bytes is None or len(pk_bytes) != PK_BYTES or len(sig_bytes) != SIG_BYTES:
            return _result(
                job_id,
                VERDICT_REJECTED,
                "ERR_INVALID_KEY_OR_SIG_LENGTH",
                f"expected pk={PK_BYTES}B and sig={SIG_BYTES}B for ML-DSA-65",
                provenance_root=prov_root,
                receipt_hash=rec_hash,
            )
        ctx_str = att.get("context", RECEIPT_DOMAIN)
        if ctx_str != RECEIPT_DOMAIN:
            return _result(
                job_id,
                VERDICT_REJECTED,
                "ERR_INVALID_CONTEXT",
                f"expected context {RECEIPT_DOMAIN!r}",
                provenance_root=prov_root,
                receipt_hash=rec_hash,
            )
        if not mldsa65_verify(pk_bytes, msg, sig_bytes, context=DEFAULT_CONTEXT):
            return _result(
                job_id,
                VERDICT_REJECTED,
                "ERR_INVALID_SIGNATURE",
                f"ML-DSA-65 signature verification failed for {vid!r}",
                provenance_root=prov_root,
                receipt_hash=rec_hash,
            )
        valid_verifiers.add(vid)

    # 10. Public evidence presence & optional inline blob digest check
    evidence = body["public_evidence"]
    if not isinstance(evidence, list) or len(evidence) == 0:
        return _result(
            job_id,
            VERDICT_UNVERIFIED,
            "ERR_MISSING_EVIDENCE",
            "no public evidence entries attached",
            provenance_root=prov_root,
            receipt_hash=rec_hash,
            valid_attestations=len(valid_verifiers),
        )
    evidence_blobs = receipt.get("evidence_blobs")
    if isinstance(evidence_blobs, dict):
        for ev in evidence:
            ev_id = ev.get("id", "")
            ev_sha = ev.get("sha256", "")
            if ev_id in evidence_blobs:
                computed = hashlib.sha256(str(evidence_blobs[ev_id]).encode("utf-8")).hexdigest()
                if computed != ev_sha:
                    return _result(
                        job_id,
                        VERDICT_REJECTED,
                        "ERR_EVIDENCE_HASH_MISMATCH",
                        f"evidence blob {ev_id!r} digest {computed} != {ev_sha}",
                        provenance_root=prov_root,
                        receipt_hash=rec_hash,
                        valid_attestations=len(valid_verifiers),
                    )

    # 11. Deterministic replay verification (catches validly signed receipts with wrong output!)
    checks = body["verifiable_checks"]
    if not isinstance(checks, list):
        return _result(job_id, VERDICT_REJECTED, "ERR_MALFORMED_RECEIPT", "verifiable_checks must be an array", provenance_root=prov_root, receipt_hash=rec_hash)
    if body["execution_mode"] == "deterministic_inference" and len(checks) == 0:
        return _result(
            job_id,
            VERDICT_UNVERIFIED,
            "ERR_MISSING_REPLAY_CHECK",
            "deterministic_inference mode requires at least one replayable check",
            provenance_root=prov_root,
            receipt_hash=rec_hash,
            valid_attestations=len(valid_verifiers),
        )
    for chk in checks:
        if not isinstance(chk, dict):
            return _result(job_id, VERDICT_REJECTED, "ERR_MALFORMED_RECEIPT", "check entry must be an object", provenance_root=prov_root, receipt_hash=rec_hash)
        kernel = chk.get("kernel", "")
        computed, err = run_deterministic_kernel(kernel, chk.get("args"))
        if err is not None:
            verdict = VERDICT_UNVERIFIED if err == "ERR_UNKNOWN_CHECK_KERNEL" else VERDICT_REJECTED
            return _result(
                job_id,
                verdict,
                err,
                f"check {chk.get('check_id', '')!r}: {err}",
                provenance_root=prov_root,
                receipt_hash=rec_hash,
                valid_attestations=len(valid_verifiers),
            )
        if computed != chk.get("claimed_output"):
            return _result(
                job_id,
                VERDICT_REJECTED,
                "ERR_REPLAY_OUTPUT_MISMATCH",
                f"check {chk.get('check_id', '')!r}: replayed {computed} != claimed {chk.get('claimed_output')}",
                provenance_root=prov_root,
                receipt_hash=rec_hash,
                valid_attestations=len(valid_verifiers),
            )

    min_att = int(registry.get("min_attestations", 1))
    if len(valid_verifiers) < min_att:
        return _result(
            job_id,
            VERDICT_UNVERIFIED,
            "ERR_INSUFFICIENT_ATTESTATIONS",
            f"got {len(valid_verifiers)} unique valid attestations, require {min_att}",
            provenance_root=prov_root,
            receipt_hash=rec_hash,
            valid_attestations=len(valid_verifiers),
        )

    # 12. Settlement policy check (separate from structural/PQ verification)
    settlement_auth = False
    settlement_code = "NO_CLAIM"
    if claim_type == "subsidy":
        if body["execution_mode"] in PROVABLE_SUBSIDY_MODES:
            settlement_auth = True
            settlement_code = "OK_SUBSIDY_ELIGIBLE"
        else:
            settlement_auth = False
            settlement_code = "ERR_BARE_QUORUM_SUBSIDY"
    elif claim_type in ("demand_fee", "research_grant"):
        settlement_auth = True
        settlement_code = "OK_FEE_ELIGIBLE"

    if seen_nonces is not None:
        seen_nonces.add(nonce)

    return _result(
        job_id,
        VERDICT_VERIFIED,
        "OK_RECEIPT_VERIFIED",
        f"verified with {len(valid_verifiers)} ML-DSA-65 attestation(s)",
        provenance_root=prov_root,
        receipt_hash=rec_hash,
        settlement_authorized=settlement_auth,
        settlement_code=settlement_code,
        valid_attestations=len(valid_verifiers),
    )


def verify_batch(
    receipts: List[Dict[str, Any]],
    registry: Dict[str, Any],
    track_nonces: bool = True,
) -> Dict[str, Any]:
    seen: Optional[Set[str]] = set() if track_nonces else None
    results = [verify_receipt(r, registry, seen_nonces=seen) for r in receipts]
    summary = {
        VERDICT_VERIFIED: sum(1 for r in results if r["verdict"] == VERDICT_VERIFIED),
        VERDICT_REJECTED: sum(1 for r in results if r["verdict"] == VERDICT_REJECTED),
        VERDICT_UNVERIFIED: sum(1 for r in results if r["verdict"] == VERDICT_UNVERIFIED),
        "settlement_authorized": sum(1 for r in results if r["settlement_authorized"]),
    }
    return {"total": len(results), "summary": summary, "results": results}
