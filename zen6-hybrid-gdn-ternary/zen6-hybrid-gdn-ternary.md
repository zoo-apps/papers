# Zen 6: Hybrid 3:1 Gated DeltaNet Linear Attention, Hierarchical Latent Sparse Attention to 10M Context, DFlash2 Drafting, and STE Ternary QAT

**Authors:** Antje Worring (CEO, Hanzo AI, Inc.), Zach Kelling (Founding CTO, Hanzo AI, Inc.), Hanzo AI Research & Zoo Labs Foundation  
**Affiliation:** Hanzo AI, Inc. · San Francisco, CA ([https://hanzo.ai](https://hanzo.ai)) & Zoo Labs Foundation ([https://zoo.ngo](https://zoo.ngo))  
**Date:** November 2026  
**Contact:** `research@hanzo.ai`

---

## Abstract

**Zen 6** standardizes the 3:1 Gated DeltaNet linear + Full Attention hybrid architecture across the **27.3B Flagship** (64L, `262K` native context, Partial Prefix RoPE `d_rot=64` + 192 position-free channels), **Zen 6 Flash 26.9B** (Hadamard-rotated ternary `PTQ1_0` 5.95 GB / `PQ2_0` 7.21 GB), and the **Zen 6 Nano** edge ladder (`0.8B / 2B / 4B / 9B`). Zen 6 introduces **D-LSA / N-LSA** (scaling to `1M` YaRN at `91.6%` RULER Tree and `10M` tokens at `72.40×` prefill / `42.50×` decode on H200), bundled **DFlash2 block-diffusion drafting** (`141.2 tok/s` code on 27B; `170.04 tok/s` on Flash GB10), and an **empirical QAT-necessity proof** showing that `zen6-nano-9b-aligned-bf16` passes **8/8** BF16 probes and `Q4_0` reaches **95.0%** HumanEval / **100.0%** GSM8K / **85.0%** MMLU (`n=20`), whereas zero-shot `PTQ1_0` collapses to **1/7** without BF16-teacher STE/KL QAT recovery.

---

## 1. Advancements Over Zen 5

1. **Uniform 3:1 Gated DeltaNet + Full Attention Hybrid:** Constant recurrent state across 75% of layers on every tier (`0.8B` through `27.3B`) with native `262K` context.
2. **D-LSA / N-LSA to 10M Context:** Prunes `99.8%–99.98%` of KV pages (`95.4%` 32K Full → `95.2%` D-LSA Flat → `94.8%` N-LSA 128K → `91.6%` D-LSA Tree 1M; `46.29×/78.57×` @ 1M GB10; `72.40×/42.50×` @ 10M H200).
3. **DFlash2 Block-Diffusion Drafting:** `141.2 tok/s` code (`2.26×`, `71.4%` accept) on 27B GB10; `92.4 tok/s` Metal / `170.04 tok/s` GB10 on Flash.
4. **Hadamard Ternary Compression (`Zen 6 Flash`):** `5.95 GB` `PTQ1_0` (`1.77 bpw`) / `7.21 GB` `PQ2_0` (`84.78` 14-test avg, `98.2%` retention vs. FP16 `86.33`; Math `96.57`, Code `89.42`).
5. **BF16-First & STE Ternary QAT Proof:** Proved zero-shot `PTQ1_0` collapse (`8/8 BF16 -> 1/7`) on dense Nano `0.8B–9B`, establishing BF16-teacher STE/KL QAT recovery and strict distinction between `Ternary->2-Bit MLX` (`bias=-d, scale=+d, q in {0,1,2}`, `0` `q==3`) and full 4-level `2-bit MLX`.

---

## 2. Measured Results (Flagship, Flash, and Nano)

| Tier | Arch (3:1, 262K) | Footprints (GiB) | Open Benchmarks (`n=20`) / Core | Throughput / Scaling |
| :--- | :--- | :--- | :--- | :--- |
| **Zen 6 (27.3B)** | 64L (48+16), D=5120 | NVFP4 MLP + FP8 attn | RULER **95.4% → 91.6%** (1M); `hanzo-gen` 9/10 | GB10 3,665.5 prefill / **141.2** DFlash2 code; MLX 64–81 |
| **Zen 6 Flash (26.9B)** | 64L (48+16) | `PTQ1_0` 5.95 GB / `PQ2_0` 7.21 GB | 14-test `PQ2_0` **84.78** (98.2% ret.) | Metal **92.4** / GB10 **170.04 tok/s** w/ DFlash2 |
| **Nano 0.8B** | 24L (18+6), D=1024 | `PTQ1` 0.56 / `PQ2` 0.57 / `Q4` 0.65 / `Q8` 0.78 | `Q4_0` recovers 6/7 probes (`PQ2`: collapse) | 0.92 s cold prefix (CUDA) |
| **Nano 2B** | 24L (18+6), D=2048 | `PTQ1` 1.20 / `PQ2` 1.24 | Zero-shot `PQ2` collapses (requires QAT) | 0.92 s cold prefix (CUDA) |
| **Nano 4B** | 32L (24+8), D=2560 | `PTQ1` 1.98 / `PQ2` 2.14 | Zero-shot `PQ2/PTQ1` 1/7 (requires QAT) | 1.60 s cold prefix (CUDA) |
| **Nano 9B** | 32L (24+8), D=4096 | `PTQ1` 5.23 / `PQ2` 5.45 / `Q4` 6.83 / `Q8` 9.15 | **`Q4_0`: 95% HE / 100% GSM8K / 85% MMLU** | **BF16 8/8 → PTQ1 1/7**; 7.06 s cold prefix |

---

## 3. Limitations & Future Work

Activating all 27.3B dense parameters per token limits local decode throughput and precludes multi-SKU shared-expert memory deduplication, motivating future sparse Mixture-of-Experts architectures built atop the 3:1 Gated DeltaNet hybrid with small active parameter budgets.
