# SPDX-License-Identifier: Apache-2.0
"""Canonical Execution Receipt verifier for Zoo Thinking Chains (FIPS 204 ML-DSA-65)."""

from .jcs import canonicalize, loads_strict
from .merkle import merkle_root, verify_inclusion_proof
from .ml_dsa_65 import (
    PK_BYTES,
    SIG_BYTES,
    SK_BYTES,
    keygen,
    keygen_internal,
    sign,
    sign_internal,
    verify,
    verify_internal,
)
from .verifier import (
    DEFAULT_CONTEXT,
    RECEIPT_DOMAIN,
    VERDICT_REJECTED,
    VERDICT_UNVERIFIED,
    VERDICT_VERIFIED,
    canonical_receipt_hash,
    compute_provenance_root,
    verify_batch,
    verify_receipt,
)

__all__ = [
    "DEFAULT_CONTEXT",
    "PK_BYTES",
    "RECEIPT_DOMAIN",
    "SIG_BYTES",
    "SK_BYTES",
    "VERDICT_REJECTED",
    "VERDICT_UNVERIFIED",
    "VERDICT_VERIFIED",
    "canonical_receipt_hash",
    "canonicalize",
    "compute_provenance_root",
    "keygen",
    "keygen_internal",
    "loads_strict",
    "merkle_root",
    "sign",
    "sign_internal",
    "verify",
    "verify_batch",
    "verify_inclusion_proof",
    "verify_receipt",
    "verify_internal",
]
