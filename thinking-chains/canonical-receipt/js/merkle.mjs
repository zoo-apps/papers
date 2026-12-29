// SPDX-License-Identifier: Apache-2.0
// Domain-separated RFC 6962 SHA-256 Merkle tree.

import { createHash } from "node:crypto";

const EMPTY_HASH = createHash("sha256").update(Buffer.alloc(0)).digest();

function sha256(buf) {
  return createHash("sha256").update(buf).digest();
}

export function leafHash(payload) {
  return sha256(Buffer.concat([Buffer.from([0x00]), payload]));
}

export function nodeHash(left, right) {
  return sha256(Buffer.concat([Buffer.from([0x01]), left, right]));
}

export function merkleRoot(leaves) {
  if (!leaves.length) return EMPTY_HASH.toString("hex");
  let level = leaves.map(leafHash);
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      if (i + 1 < level.length) {
        next.push(nodeHash(level[i], level[i + 1]));
      } else {
        next.push(level[i]);
      }
    }
    level = next;
  }
  return level[0].toString("hex");
}
