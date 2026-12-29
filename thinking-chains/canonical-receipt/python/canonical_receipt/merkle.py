# SPDX-License-Identifier: Apache-2.0
"""Domain-separated RFC 6962 SHA-256 Merkle tree for receipt provenance."""

from __future__ import annotations

import hashlib
from typing import List, Tuple

EMPTY_HASH = hashlib.sha256(b"").digest()
LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def leaf_hash(payload: bytes) -> bytes:
    return hashlib.sha256(LEAF_PREFIX + payload).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def merkle_root(leaves: List[bytes]) -> str:
    """Compute hex SHA-256 RFC 6962-style Merkle root over raw leaf payloads."""
    if not leaves:
        return EMPTY_HASH.hex()
    level = [leaf_hash(item) for item in leaves]
    while len(level) > 1:
        nxt: List[bytes] = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(node_hash(level[i], level[i + 1]))
            else:
                nxt.append(level[i])  # promote odd node unchanged
        level = nxt
    return level[0].hex()


def inclusion_proof(leaves: List[bytes], index: int) -> List[Tuple[str, str]]:
    """Build (side, sibling_hex) inclusion proof where side is 'L' or 'R'."""
    if not (0 <= index < len(leaves)):
        raise IndexError(f"leaf index {index} out of range for {len(leaves)} leaves")
    level = [leaf_hash(item) for item in leaves]
    idx = index
    proof: List[Tuple[str, str]] = []
    while len(level) > 1:
        nxt: List[bytes] = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                if i == idx:
                    proof.append(("R", level[i + 1].hex()))
                elif i + 1 == idx:
                    proof.append(("L", level[i].hex()))
                nxt.append(node_hash(level[i], level[i + 1]))
            else:
                nxt.append(level[i])
        idx //= 2
        level = nxt
    return proof


def verify_inclusion_proof(
    payload: bytes,
    proof: List[Tuple[str, str]],
    expected_root_hex: str,
) -> bool:
    cur = leaf_hash(payload)
    for side, sib_hex in proof:
        sib = bytes.fromhex(sib_hex)
        if side == "L":
            cur = node_hash(sib, cur)
        elif side == "R":
            cur = node_hash(cur, sib)
        else:
            return False
    return cur.hex() == expected_root_hex
