// SPDX-License-Identifier: Apache-2.0
// Strict RFC 8785 (JCS) canonicalizer (integer-only for canonical identity fields).

export class CanonicalJSONError extends Error {
  constructor(message) {
    super(message);
    this.name = "CanonicalJSONError";
  }
}

function encodeString(s) {
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const nxt = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      if (nxt < 0xdc00 || nxt > 0xdfff) {
        throw new CanonicalJSONError(`ERR_LONE_SURROGATE: U+${code.toString(16)}`);
      }
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new CanonicalJSONError(`ERR_LONE_SURROGATE: U+${code.toString(16)}`);
    }
  }
  return JSON.stringify(s);
}

function encodeValue(val) {
  if (val === null) return "null";
  const t = typeof val;
  if (t === "boolean") return val ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(val)) {
      throw new CanonicalJSONError(`ERR_NON_FINITE_NUMBER: ${val}`);
    }
    if (!Number.isInteger(val)) {
      throw new CanonicalJSONError(`ERR_FLOAT_FORBIDDEN: float ${val} is disallowed in integer-only canonical JSON`);
    }
    if (!Number.isSafeInteger(val)) {
      throw new CanonicalJSONError(`ERR_INTEGER_OUT_OF_RANGE: ${val}`);
    }
    return Object.is(val, -0) ? "0" : String(val);
  }
  if (t === "string") return encodeString(val);
  if (Array.isArray(val)) return "[" + val.map(encodeValue).join(",") + "]";
  if (t === "object") {
    // JS string comparison (< / >) orders by UTF-16 code units, matching RFC 8785 §3.2.3.
    const keys = Object.keys(val).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return "{" + keys.map((k) => encodeString(k) + ":" + encodeValue(val[k])).join(",") + "}";
  }
  throw new CanonicalJSONError(`ERR_UNSUPPORTED_TYPE: ${t}`);
}

export function canonicalize(obj) {
  return Buffer.from(encodeValue(obj), "utf8");
}
