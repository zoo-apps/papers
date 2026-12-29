# SPDX-License-Identifier: Apache-2.0
"""CLI for the Python FIPS 204 ML-DSA-65 Canonical Execution Receipt verifier."""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

from .jcs import loads_strict
from .verifier import verify_batch, verify_receipt


def main() -> int:
    parser = argparse.ArgumentParser(prog="canonical-receipt-py")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_verify = sub.add_parser("verify", help="Verify a single receipt JSON file")
    p_verify.add_argument("--registry", required=True)
    p_verify.add_argument("--receipt", required=True)

    p_batch = sub.add_parser("verify-batch", help="Verify a batch JSON array of receipts")
    p_batch.add_argument("--registry", required=True)
    p_batch.add_argument("--fixtures", required=True)
    p_batch.add_argument("--no-nonce-tracking", action="store_true")
    p_batch.add_argument("--out", default="")

    p_bench = sub.add_parser("benchmark", help="Time batch verification and emit JSON report")
    p_bench.add_argument("--registry", required=True)
    p_bench.add_argument("--fixtures", required=True)
    p_bench.add_argument("--out", required=True)

    args = parser.parse_args()

    registry = loads_strict(Path(args.registry).read_text(encoding="utf-8"))

    if args.cmd == "verify":
        receipt = loads_strict(Path(args.receipt).read_text(encoding="utf-8"))
        res = verify_receipt(receipt, registry)
        print(json.dumps(res, indent=2))
        return 0 if res["verdict"] == "VERIFIED" else 1

    fixtures = loads_strict(Path(args.fixtures).read_text(encoding="utf-8"))
    if args.cmd == "verify-batch":
        report = verify_batch(fixtures, registry, track_nonces=not args.no_nonce_tracking)
        text = json.dumps(report, indent=2)
        if args.out:
            Path(args.out).write_text(text + "\n", encoding="utf-8")
        else:
            print(text)
        return 0

    if args.cmd == "benchmark":
        t0 = time.perf_counter()
        report = verify_batch(fixtures, registry, track_nonces=True)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        report["runtime"] = "python-3.11-stdlib-mldsa65"
        report["elapsed_ms"] = round(elapsed_ms, 3)
        report["jobs_per_sec"] = round((len(fixtures) / elapsed_ms) * 1000.0, 2) if elapsed_ms > 0 else 0.0
        Path(args.out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"runtime": report["runtime"], "total": report["total"], "elapsed_ms": report["elapsed_ms"], "jobs_per_sec": report["jobs_per_sec"], "summary": report["summary"]}))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
