// SPDX-License-Identifier: Apache-2.0
// CLI for independent Node.js FIPS 204 ML-DSA-65 canonical receipt verification.

import { readFileSync, writeFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { verifyBatch, verifyReceipt } from "./verifier.mjs";

function parseArgs(argv) {
  const cmd = argv[0];
  const opts = {};
  for (let i = 1; i < argv.length; i++) {
    if (argv[i].startsWith("--")) {
      const key = argv[i].slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("--")) {
        opts[key] = true;
      } else {
        opts[key] = next;
        i++;
      }
    }
  }
  return { cmd, opts };
}

const { cmd, opts } = parseArgs(process.argv.slice(2));
if (!cmd || !opts.registry) {
  console.error("Usage: node cli.mjs <verify|verify-batch|benchmark> --registry <path> [--receipt|--fixtures <path>] [--out <path>]");
  process.exit(2);
}

const registry = JSON.parse(readFileSync(opts.registry, "utf8"));

if (cmd === "verify") {
  const receipt = JSON.parse(readFileSync(opts.receipt, "utf8"));
  const res = verifyReceipt(receipt, registry);
  console.log(JSON.stringify(res, null, 2));
  process.exit(res.verdict === "VERIFIED" ? 0 : 1);
}

const fixtures = JSON.parse(readFileSync(opts.fixtures, "utf8"));

if (cmd === "verify-batch") {
  const report = verifyBatch(fixtures, registry, !opts["no-nonce-tracking"]);
  const text = JSON.stringify(report, null, 2);
  if (opts.out) writeFileSync(opts.out, text + "\n", "utf8");
  else console.log(text);
  process.exit(0);
}

if (cmd === "benchmark") {
  const t0 = performance.now();
  const report = verifyBatch(fixtures, registry, true);
  const elapsedMs = Number((performance.now() - t0).toFixed(3));
  report.runtime = `node-${process.version}-noble-pq-0.8.1-mldsa65`;
  report.elapsed_ms = elapsedMs;
  report.jobs_per_sec = elapsedMs > 0 ? Number(((fixtures.length / elapsedMs) * 1000).toFixed(2)) : 0;
  writeFileSync(opts.out, JSON.stringify(report, null, 2) + "\n", "utf8");
  console.log(
    JSON.stringify({
      runtime: report.runtime,
      total: report.total,
      elapsed_ms: report.elapsed_ms,
      jobs_per_sec: report.jobs_per_sec,
      summary: report.summary,
    })
  );
  process.exit(0);
}

console.error(`Unknown command: ${cmd}`);
process.exit(2);
