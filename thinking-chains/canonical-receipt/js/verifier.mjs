// SPDX-License-Identifier: Apache-2.0
// Independent Node.js verifier using audited @noble/post-quantum FIPS 204 ml_dsa65.

import { createHash } from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { canonicalize } from "./jcs.mjs";
import { merkleRoot } from "./merkle.mjs";

export const SCHEMA_VERSION = "1.0.0";
export const RECEIPT_DOMAIN = "zoo.thinking-chains.receipt.v1";
export const DEFAULT_CONTEXT = Buffer.from(RECEIPT_DOMAIN, "utf8");
export const ALLOWED_SIGNATURE_SCHEME = "ML-DSA-65";
export const PK_BYTES = 1952;
export const SIG_BYTES = 3309;
const GENESIS_HASH = "0".repeat(64);
const HEX64_RE = /^[0-9a-f]{64}$/;
const B64_RE = /^[A-Za-z0-9+/]*={0,2}$/;

const ALLOWED_MODES = new Set([
  "deterministic_inference",
  "subjective_node_cognition",
  "quorum_inference",
  "attested_confidential_inference",
]);
const PROVABLE_SUBSIDY_MODES = new Set([
  "deterministic_inference",
  "attested_confidential_inference",
]);
const ALLOWED_CLAIM_TYPES = new Set(["demand_fee", "subsidy", "research_grant", "none"]);
const ALLOWED_GOV_ACTIONS = new Set([
  "",
  "none",
  "recommend",
  "flag_conflict",
  "estimate_value",
  "prepare_plan",
]);
const FORBIDDEN_COT_KEYS = new Set([
  "private_cot",
  "hidden_reasoning",
  "internal_thoughts",
  "raw_cot",
  "chain_of_thought_private",
]);
const REQUIRED_BODY_KEYS = [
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
];

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function containsPrivateCot(obj) {
  if (Array.isArray(obj)) return obj.some(containsPrivateCot);
  if (obj && typeof obj === "object") {
    for (const [k, v] of Object.entries(obj)) {
      if (FORBIDDEN_COT_KEYS.has(k)) return true;
      if (k === "opaque_cot_blob" && v === true) return true;
      if (containsPrivateCot(v)) return true;
    }
  }
  return false;
}

function isHex64(s) {
  return typeof s === "string" && HEX64_RE.test(s);
}

function decodeB64Strict(s) {
  if (typeof s !== "string" || !s || s.length % 4 !== 0 || !B64_RE.test(s)) return null;
  const buf = Buffer.from(s, "base64");
  return buf.toString("base64") === s ? buf : null;
}

function isStrictInt(v) {
  return typeof v === "number" && Number.isInteger(v) && Number.isSafeInteger(v);
}

export function computeProvenanceRoot(body) {
  return merkleRoot([
    canonicalize(body.inputs),
    canonicalize(body.authorized_tools),
    canonicalize(body.public_evidence),
    canonicalize(body.verifiable_checks),
    canonicalize(body.result),
  ]);
}

export function canonicalReceiptHash(body, provRoot = null) {
  const prov = provRoot ?? computeProvenanceRoot(body);
  const core = { ...body, provenance_root: prov };
  return sha256Hex(Buffer.concat([Buffer.from(RECEIPT_DOMAIN, "utf8"), Buffer.from([0x00]), canonicalize(core)]));
}

export function signingMessage(receiptHashHex) {
  return Buffer.concat([Buffer.from(RECEIPT_DOMAIN, "utf8"), Buffer.from([0x00]), Buffer.from(receiptHashHex, "hex")]);
}

function runDeterministicKernel(kernel, args) {
  if (!args || typeof args !== "object" || Array.isArray(args)) return [null, "ERR_INVALID_CHECK_ARGS"];
  if (kernel === "sum_int") {
    const vals = args.values;
    if (!Array.isArray(vals) || !vals.length || !vals.every(isStrictInt)) return [null, "ERR_INVALID_CHECK_ARGS"];
    return [vals.reduce((a, b) => a + b, 0), null];
  }
  if (kernel === "weighted_score_bps") {
    const { scores, weights } = args;
    if (
      !Array.isArray(scores) ||
      !Array.isArray(weights) ||
      !scores.length ||
      scores.length !== weights.length ||
      !scores.every(isStrictInt) ||
      !weights.every((w) => isStrictInt(w) && w >= 0)
    ) {
      return [null, "ERR_INVALID_CHECK_ARGS"];
    }
    const totalW = weights.reduce((a, b) => a + b, 0);
    if (totalW <= 0) return [null, "ERR_INVALID_CHECK_ARGS"];
    let num = 0n;
    for (let i = 0; i < scores.length; i++) num += BigInt(scores[i]) * BigInt(weights[i]);
    const den = BigInt(totalW);
    let q = num / den;
    if (num < 0n && num % den !== 0n) q -= 1n; // floor division matching Python //
    return [Number(q), null];
  }
  if (kernel === "threshold_count") {
    const { values, threshold } = args;
    if (!Array.isArray(values) || !isStrictInt(threshold) || !values.every(isStrictInt)) {
      return [null, "ERR_INVALID_CHECK_ARGS"];
    }
    return [values.filter((v) => v >= threshold).length, null];
  }
  if (kernel === "linear_reward_int") {
    const { fee, burn_bps, share_bps } = args;
    if (
      ![fee, burn_bps, share_bps].every(isStrictInt) ||
      fee < 0 ||
      burn_bps < 0 ||
      burn_bps > 10000 ||
      share_bps < 0 ||
      share_bps > 10000
    ) {
      return [null, "ERR_INVALID_CHECK_ARGS"];
    }
    const net = (BigInt(fee) * BigInt(10000 - burn_bps)) / 10000n;
    return [Number((net * BigInt(share_bps)) / 10000n), null];
  }
  return [null, "ERR_UNKNOWN_CHECK_KERNEL"];
}

function makeResult(jobId, verdict, code, detail, opts = {}) {
  return {
    job_id: jobId,
    verdict,
    code,
    detail,
    provenance_root: opts.provenance_root ?? "",
    canonical_receipt_hash: opts.canonical_receipt_hash ?? "",
    settlement_authorized: opts.settlement_authorized ?? false,
    settlement_code: opts.settlement_code ?? "NONE",
    valid_attestations: opts.valid_attestations ?? 0,
  };
}

export function verifyReceipt(receipt, registry, seenNonces = null) {
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    return makeResult("", "REJECTED", "ERR_MALFORMED_RECEIPT", "receipt must be a JSON object");
  }
  const body = receipt.body;
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return makeResult("", "REJECTED", "ERR_MALFORMED_RECEIPT", "missing receipt body object");
  }
  const jobId = String(body.job_id ?? "");

  if (containsPrivateCot(receipt)) {
    return makeResult(jobId, "REJECTED", "ERR_PRIVATE_COT_FORBIDDEN", "private/opaque chain-of-thought fields are forbidden");
  }
  const missing = REQUIRED_BODY_KEYS.filter((k) => !(k in body));
  if (missing.length) {
    return makeResult(jobId, "REJECTED", "ERR_MALFORMED_RECEIPT", `missing body fields: ${missing.join(", ")}`);
  }
  if (body.schema_version !== SCHEMA_VERSION) {
    return makeResult(jobId, "REJECTED", "ERR_UNSUPPORTED_SCHEMA_VERSION", `expected ${SCHEMA_VERSION}`);
  }
  for (const sf of ["job_id", "research_objective", "nonce", "executor_id", "model_id", "model_version"]) {
    if (typeof body[sf] !== "string" || !body[sf].trim()) {
      return makeResult(jobId, "REJECTED", "ERR_MALFORMED_RECEIPT", `field ${sf} must be a non-empty string`);
    }
  }
  if (!ALLOWED_MODES.has(body.execution_mode)) {
    return makeResult(jobId, "REJECTED", "ERR_UNAUTHORIZED_PROFILE", `unknown execution_mode ${body.execution_mode}`);
  }

  let provRoot, recHash;
  try {
    provRoot = computeProvenanceRoot(body);
    recHash = canonicalReceiptHash(body, provRoot);
  } catch (err) {
    return makeResult(jobId, "REJECTED", "ERR_CANONICALIZATION_FAILED", err.message);
  }
  const baseOpts = { provenance_root: provRoot, canonical_receipt_hash: recHash };

  const settlement = body.settlement;
  if (!settlement || typeof settlement !== "object" || Array.isArray(settlement)) {
    return makeResult(jobId, "REJECTED", "ERR_MALFORMED_RECEIPT", "settlement must be an object", baseOpts);
  }
  const govAction = settlement.requested_governance_action ?? "none";
  if (!ALLOWED_GOV_ACTIONS.has(govAction)) {
    return makeResult(jobId, "REJECTED", "ERR_CONSTITUTIONAL_FORBIDDEN_ACTION", `forbidden governance action ${govAction}`, baseOpts);
  }
  const claimType = settlement.claim_type ?? "none";
  if (!ALLOWED_CLAIM_TYPES.has(claimType)) {
    return makeResult(jobId, "REJECTED", "ERR_MALFORMED_RECEIPT", `unknown claim_type ${claimType}`, baseOpts);
  }

  const profile = body.execution_profile;
  if (!profile || typeof profile !== "object" || Array.isArray(profile)) {
    return makeResult(jobId, "REJECTED", "ERR_UNAUTHORIZED_PROFILE", "execution_profile must be an object", baseOpts);
  }
  const allowedProfiles = new Set(registry.allowed_profiles ?? []);
  const allowedModels = new Set(registry.allowed_models ?? []);
  const modelKey = `${body.model_id}@${body.model_version}`;
  if (!allowedProfiles.has(profile.profile_id ?? "") || !allowedModels.has(modelKey)) {
    return makeResult(jobId, "REJECTED", "ERR_UNAUTHORIZED_PROFILE", `profile or model ${modelKey} not allowed`, baseOpts);
  }

  if (!Array.isArray(body.authorized_tools) || !Array.isArray(body.tools_used)) {
    return makeResult(jobId, "REJECTED", "ERR_MALFORMED_RECEIPT", "tools fields must be arrays", baseOpts);
  }
  const regTools = new Set(registry.allowed_tools ?? []);
  const declTools = new Set(body.authorized_tools);
  for (const t of body.tools_used) {
    if (!t || typeof t !== "object" || typeof t.name !== "string" || !isHex64(t.call_digest)) {
      return makeResult(jobId, "REJECTED", "ERR_MALFORMED_RECEIPT", "invalid tools_used entry", baseOpts);
    }
    if (!declTools.has(t.name) || !regTools.has(t.name)) {
      return makeResult(jobId, "REJECTED", "ERR_UNAUTHORIZED_TOOL", `tool ${t.name} is not authorized`, baseOpts);
    }
  }

  if (receipt.claimed_provenance_root !== undefined && receipt.claimed_provenance_root !== null && receipt.claimed_provenance_root !== provRoot) {
    return makeResult(jobId, "REJECTED", "ERR_PROVENANCE_ROOT_MISMATCH", `claimed != computed`, baseOpts);
  }
  if (receipt.claimed_receipt_hash !== undefined && receipt.claimed_receipt_hash !== null && receipt.claimed_receipt_hash !== recHash) {
    return makeResult(jobId, "REJECTED", "ERR_RECEIPT_HASH_MISMATCH", `claimed != computed`, baseOpts);
  }

  if (!Array.isArray(body.intermediate_artifacts)) {
    return makeResult(jobId, "REJECTED", "ERR_MALFORMED_RECEIPT", "intermediate_artifacts must be an array", baseOpts);
  }
  let prev = GENESIS_HASH;
  for (const art of body.intermediate_artifacts) {
    if (!art || typeof art !== "object" || !isHex64(art.sha256) || !isHex64(art.prev_hash)) {
      return makeResult(jobId, "REJECTED", "ERR_ARTIFACT_CHAIN_BROKEN", "invalid artifact digest format", baseOpts);
    }
    if (art.prev_hash !== prev) {
      return makeResult(jobId, "REJECTED", "ERR_ARTIFACT_CHAIN_BROKEN", "prev_hash does not link to prior artifact", baseOpts);
    }
    prev = art.sha256;
  }

  if (seenNonces && seenNonces.has(body.nonce)) {
    return makeResult(jobId, "REJECTED", "ERR_DUPLICATE_NONCE", `nonce ${body.nonce} already used`, baseOpts);
  }

  const attestations = receipt.attestations;
  if (!Array.isArray(attestations) || !attestations.length) {
    return makeResult(jobId, "UNVERIFIED", "ERR_MISSING_ATTESTATION", "no verifier attestations present", baseOpts);
  }

  const verifiersMap = registry.verifiers ?? {};
  const msg = signingMessage(recHash);
  const validVerifiers = new Set();
  for (const att of attestations) {
    if (!att || typeof att !== "object" || Array.isArray(att)) {
      return makeResult(jobId, "REJECTED", "ERR_MALFORMED_ATTESTATION", "attestation must be an object", baseOpts);
    }
    if (att.signature_scheme !== ALLOWED_SIGNATURE_SCHEME) {
      return makeResult(jobId, "REJECTED", "ERR_FORBIDDEN_SIGNATURE_SCHEME", `only ML-DSA-65 permitted`, baseOpts);
    }
    const vid = att.verifier_id ?? "";
    if (typeof vid !== "string" || !vid) {
      return makeResult(jobId, "REJECTED", "ERR_MALFORMED_ATTESTATION", "missing verifier_id", baseOpts);
    }
    if (vid === body.executor_id) {
      return makeResult(jobId, "REJECTED", "ERR_SELF_ATTESTATION", "executor cannot self-attest", baseOpts);
    }
    const regPkB64 = verifiersMap[vid];
    if (typeof regPkB64 !== "string") {
      return makeResult(jobId, "REJECTED", "ERR_UNKNOWN_VERIFIER", `unknown verifier ${vid}`, baseOpts);
    }
    if (att.public_key_b64 !== regPkB64) {
      return makeResult(jobId, "REJECTED", "ERR_VERIFIER_KEY_MISMATCH", `key mismatch for ${vid}`, baseOpts);
    }
    const pkBytes = decodeB64Strict(att.public_key_b64);
    const sigBytes = decodeB64Strict(att.signature_b64);
    if (!pkBytes || !sigBytes || pkBytes.length !== PK_BYTES || sigBytes.length !== SIG_BYTES) {
      return makeResult(jobId, "REJECTED", "ERR_INVALID_KEY_OR_SIG_LENGTH", "invalid ML-DSA-65 key/sig length", baseOpts);
    }
    const ctxStr = att.context ?? RECEIPT_DOMAIN;
    if (ctxStr !== RECEIPT_DOMAIN) {
      return makeResult(jobId, "REJECTED", "ERR_INVALID_CONTEXT", `expected context ${RECEIPT_DOMAIN}`, baseOpts);
    }
    let ok = false;
    try {
      ok = ml_dsa65.verify(sigBytes, msg, pkBytes, { context: DEFAULT_CONTEXT });
    } catch {
      ok = false;
    }
    if (!ok) {
      return makeResult(jobId, "REJECTED", "ERR_INVALID_SIGNATURE", `ML-DSA-65 verify failed for ${vid}`, baseOpts);
    }
    validVerifiers.add(vid);
  }

  if (!Array.isArray(body.public_evidence) || !body.public_evidence.length) {
    return makeResult(jobId, "UNVERIFIED", "ERR_MISSING_EVIDENCE", "no public evidence entries attached", {
      ...baseOpts,
      valid_attestations: validVerifiers.size,
    });
  }
  if (receipt.evidence_blobs && typeof receipt.evidence_blobs === "object" && !Array.isArray(receipt.evidence_blobs)) {
    for (const ev of body.public_evidence) {
      if (ev.id in receipt.evidence_blobs) {
        const computed = sha256Hex(Buffer.from(String(receipt.evidence_blobs[ev.id]), "utf8"));
        if (computed !== ev.sha256) {
          return makeResult(jobId, "REJECTED", "ERR_EVIDENCE_HASH_MISMATCH", `evidence blob ${ev.id} mismatch`, {
            ...baseOpts,
            valid_attestations: validVerifiers.size,
          });
        }
      }
    }
  }

  if (!Array.isArray(body.verifiable_checks)) {
    return makeResult(jobId, "REJECTED", "ERR_MALFORMED_RECEIPT", "verifiable_checks must be an array", baseOpts);
  }
  if (body.execution_mode === "deterministic_inference" && !body.verifiable_checks.length) {
    return makeResult(jobId, "UNVERIFIED", "ERR_MISSING_REPLAY_CHECK", "deterministic_inference requires check", {
      ...baseOpts,
      valid_attestations: validVerifiers.size,
    });
  }
  for (const chk of body.verifiable_checks) {
    if (!chk || typeof chk !== "object" || Array.isArray(chk)) {
      return makeResult(jobId, "REJECTED", "ERR_MALFORMED_RECEIPT", "invalid check entry", baseOpts);
    }
    const [computed, err] = runDeterministicKernel(chk.kernel, chk.args);
    if (err) {
      return makeResult(jobId, err === "ERR_UNKNOWN_CHECK_KERNEL" ? "UNVERIFIED" : "REJECTED", err, err, {
        ...baseOpts,
        valid_attestations: validVerifiers.size,
      });
    }
    if (computed !== chk.claimed_output) {
      return makeResult(
        jobId,
        "REJECTED",
        "ERR_REPLAY_OUTPUT_MISMATCH",
        `check ${chk.check_id}: replayed ${computed} != claimed ${chk.claimed_output}`,
        { ...baseOpts, valid_attestations: validVerifiers.size }
      );
    }
  }

  const minAtt = Number(registry.min_attestations ?? 1);
  if (validVerifiers.size < minAtt) {
    return makeResult(jobId, "UNVERIFIED", "ERR_INSUFFICIENT_ATTESTATIONS", "insufficient attestations", {
      ...baseOpts,
      valid_attestations: validVerifiers.size,
    });
  }

  let settlementAuth = false;
  let settlementCode = "NO_CLAIM";
  if (claimType === "subsidy") {
    if (PROVABLE_SUBSIDY_MODES.has(body.execution_mode)) {
      settlementAuth = true;
      settlementCode = "OK_SUBSIDY_ELIGIBLE";
    } else {
      settlementAuth = false;
      settlementCode = "ERR_BARE_QUORUM_SUBSIDY";
    }
  } else if (claimType === "demand_fee" || claimType === "research_grant") {
    settlementAuth = true;
    settlementCode = "OK_FEE_ELIGIBLE";
  }

  if (seenNonces) seenNonces.add(body.nonce);
  return makeResult(jobId, "VERIFIED", "OK_RECEIPT_VERIFIED", `verified with ${validVerifiers.size} ML-DSA-65 attestation(s)`, {
    ...baseOpts,
    settlement_authorized: settlementAuth,
    settlement_code: settlementCode,
    valid_attestations: validVerifiers.size,
  });
}

export function verifyBatch(receipts, registry, trackNonces = true) {
  const seen = trackNonces ? new Set() : null;
  const results = receipts.map((r) => verifyReceipt(r, registry, seen));
  const summary = {
    VERIFIED: results.filter((r) => r.verdict === "VERIFIED").length,
    REJECTED: results.filter((r) => r.verdict === "REJECTED").length,
    UNVERIFIED: results.filter((r) => r.verdict === "UNVERIFIED").length,
    settlement_authorized: results.filter((r) => r.settlement_authorized).length,
  };
  return { total: results.length, summary, results };
}
