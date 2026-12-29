# SPDX-License-Identifier: Apache-2.0
"""Unit and adversarial test suite for canonical_receipt (Python FIPS 204 ML-DSA-65)."""

from __future__ import annotations

import base64
import copy
import json
import random
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(ROOT / "python"))

from canonical_receipt import (
    DEFAULT_CONTEXT,
    PK_BYTES,
    SIG_BYTES,
    SK_BYTES,
    canonical_receipt_hash,
    canonicalize,
    compute_provenance_root,
    keygen,
    loads_strict,
    merkle_root,
    sign,
    verify,
    verify_batch,
    verify_inclusion_proof,
    verify_receipt,
)
from canonical_receipt.jcs import CanonicalJSONError
from canonical_receipt.merkle import inclusion_proof

FIX = ROOT / "fixtures"


def _shuffle_dict_keys(obj, rng: random.Random):
    if isinstance(obj, dict):
        items = list(obj.items())
        rng.shuffle(items)
        return {k: _shuffle_dict_keys(v, rng) for k, v in items}
    if isinstance(obj, list):
        return [_shuffle_dict_keys(x, rng) for x in obj]
    return obj


class TestMLDSA65AndJCS(unittest.TestCase):
    def test_parity_vectors(self) -> None:
        vecs = json.loads((FIX / "mldsa65_parity_vectors.v1.json").read_text(encoding="utf-8"))
        self.assertEqual(len(vecs), 3)
        for v in vecs:
            seed = bytes.fromhex(v["seed_hex"])
            msg = bytes.fromhex(v["message_hex"])
            pk, sk = keygen(seed)
            self.assertEqual(len(pk), PK_BYTES)
            self.assertEqual(len(sk), SK_BYTES)
            self.assertEqual(base64.b64encode(pk).decode("ascii"), v["pk_b64"])
            sig = sign(sk, msg, context=DEFAULT_CONTEXT, rnd=bytes(32))
            self.assertEqual(len(sig), SIG_BYTES)
            self.assertEqual(base64.b64encode(sig).decode("ascii"), v["sig_b64"])
            self.assertTrue(verify(pk, msg, sig, context=DEFAULT_CONTEXT))
            self.assertFalse(verify(pk, msg, sig, context=b"wrong-context"))
            tampered = bytearray(sig)
            tampered[0] ^= 0x80
            self.assertFalse(verify(pk, msg, bytes(tampered), context=DEFAULT_CONTEXT))

    def test_jcs_strict_rules(self) -> None:
        self.assertEqual(canonicalize({"b": 1, "a": 2}), b'{"a":2,"b":1}')
        with self.assertRaises(CanonicalJSONError):
            canonicalize({"x": 1.5})
        with self.assertRaises(CanonicalJSONError):
            loads_strict('{"a":1,"a":2}')
        with self.assertRaises(CanonicalJSONError):
            loads_strict('{"a":NaN}')

    def test_merkle_inclusion(self) -> None:
        leaves = [f"leaf-{i}".encode("utf-8") for i in range(5)]
        root = merkle_root(leaves)
        for i, leaf in enumerate(leaves):
            proof = inclusion_proof(leaves, i)
            self.assertTrue(verify_inclusion_proof(leaf, proof, root))
        bad_proof = inclusion_proof(leaves, 2)
        self.assertFalse(verify_inclusion_proof(b"leaf-999", bad_proof, root))


class TestCanonicalReceipts(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = json.loads((FIX / "registry.v1.json").read_text(encoding="utf-8"))
        cls.jobs = json.loads((FIX / "jobs_100.v1.json").read_text(encoding="utf-8"))
        cls.adv = json.loads((FIX / "adversarial.v1.json").read_text(encoding="utf-8"))

    def test_100_jobs_all_verified(self) -> None:
        self.assertEqual(len(self.jobs), 100)
        report = verify_batch(self.jobs, self.registry, track_nonces=True)
        self.assertEqual(report["summary"]["VERIFIED"], 100)
        self.assertEqual(report["summary"]["REJECTED"], 0)
        self.assertEqual(report["summary"]["UNVERIFIED"], 0)
        self.assertEqual(report["summary"]["settlement_authorized"], 100)

    def test_key_order_permutation_invariance(self) -> None:
        rng = random.Random(42)
        sample = self.jobs[0]
        base_prov = compute_provenance_root(sample["body"])
        base_hash = canonical_receipt_hash(sample["body"], base_prov)
        for _ in range(10):
            shuffled_body = _shuffle_dict_keys(copy.deepcopy(sample["body"]), rng)
            p = compute_provenance_root(shuffled_body)
            h = canonical_receipt_hash(shuffled_body, p)
            self.assertEqual(p, base_prov)
            self.assertEqual(h, base_hash)

    def test_duplicate_nonce_replay_rejected(self) -> None:
        seen = set()
        r1 = verify_receipt(self.jobs[0], self.registry, seen_nonces=seen)
        r2 = verify_receipt(self.jobs[0], self.registry, seen_nonces=seen)
        self.assertEqual(r1["verdict"], "VERIFIED")
        self.assertEqual(r2["verdict"], "REJECTED")
        self.assertEqual(r2["code"], "ERR_DUPLICATE_NONCE")

    def test_adversarial_suite(self) -> None:
        self.assertEqual(len(self.adv), 24)
        for case in self.adv:
            with self.subTest(case=case["case_id"]):
                res = verify_receipt(case["receipt"], self.registry)
                self.assertEqual(res["verdict"], case["expected_verdict"])
                self.assertEqual(res["code"], case["expected_code"])
                self.assertEqual(res["settlement_authorized"], case["expected_settlement_authorized"])


if __name__ == "__main__":
    unittest.main()
