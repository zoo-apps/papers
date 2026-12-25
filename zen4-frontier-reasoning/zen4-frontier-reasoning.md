# Zen 4: Frontier Reasoning, Hierarchical Hybrid Attention to 1M Context, and Sparse Trillion-Parameter Scaling

**Authors:** Antje Worring (CEO, Hanzo AI, Inc.), Zach Kelling (Founding CTO, Hanzo AI, Inc.), Hanzo AI Research & Zoo Labs Foundation  
**Affiliation:** Hanzo AI, Inc. · San Francisco, CA ([https://hanzo.ai](https://hanzo.ai)) & Zoo Labs Foundation ([https://zoo.ngo](https://zoo.ngo))  
**Date:** February 2026  
**Contact:** `research@hanzo.ai`

---

## Abstract

**Zen 4** introduced **Hierarchical Hybrid Attention (HHA)** (`4,096` local window + `512` global anchors, RoPE $\theta=5\times 10^6$), slashing 14B 128K KV cache by **-76%** (`34 GB -> 8.1 GB`), cutting FLOPs by **-40%** (`28.6T -> 17.2T`), lifting A100 FP16 throughput by **+48%** (`2,840 -> 4,210 tok/s`), and extending context to **1M tokens** (`91.7%` NIAH-1M, `87.3%` RULER-128K). Alongside HHA, Zen 4 scaled verifiable-reward reasoning (`Zen4-Thinking 72B`: **84.2%** AIME 2025, **84.7%** GPQA Diamond), repository coding (`Zen4-Coder-Pro 72B-A18B`: **71.2%** SWE-bench Verified, **96.8%** HumanEval), and sparse trillion-parameter routing (`Zen4-Ultra 1.02T-A96B`: **95.2%** MMLU).

---

## 1. Advancements Over Zen 3

1. **Hierarchical Hybrid Attention (HHA):** `-76%` KV cache at 128K (`8.1 GB`), `-42%` 32K TTFT (`520 ms`), `-40%` FLOPs, `+48%` throughput (`4,210 tok/s`), `1M` context (`28.4 GB` KV).
2. **Iso-Scale 14B Intelligence Jump:** `Zen4 14.3B` beat `Zen3 14B` by `+8.1 pp` HumanEval (`88.3%`), `+4.8 pp` GSM8K (`93.7%`), `+6.3 pp` MMLU (`85.4%`), and `+8.1 pp` GPQA Diamond (`67.4%`).
3. **Verifiable-Reward Thinking (`Zen4-Thinking 72B`):** `84.2%` AIME 2025, `87.5%` AIME 2024, `84.7%` GPQA Diamond, `93.7%` MATH Level-5.
4. **Sparse Coding Frontier (`Zen4-Coder-Pro 72B-A18B`):** `71.2%` SWE-bench Verified, `96.8%` HumanEval, `91.4%` competition LiveCodeBench.
5. **Trillion-Parameter Sparse Scaling (`Zen4-Ultra 1.02T-A96B`):** `95.2%` MMLU, `92.7%` IFEval, `48K` tok/s prefill / `420` tok/s decode on 8×H100 NVL.

---

## 2. Standalone & Harness Benchmark Results

| Zen 4 SKU | Context | HumanEval | GSM8K | MMLU | GPQA | AIME25 | SWE-V | Additional Results |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Zen4-Mini (4.1B)** | 32K | 74.3% | 81.2% | 71.8% | — | — | — | `hanzo-gen` minimal 10/10 (100%) |
| **Zen4 (14.3B)** | **1M** | **88.3%** | **93.7%** | **85.4%** | 67.4% | — | — | RULER-128K **87.3%**; NIAH-1M **91.7%** |
| **Zen4-Pro (72.7B)** | 128K | 93.2% | **96.8%** | 91.8% | 74.3% | — | 48.7% | IFEval 88.4% |
| **Zen4-Thinking (72.7B)** | 128K | — | — | — | **84.7%** | **84.2%** | — | AIME24 87.5%; MATH-L5 93.7% |
| **Zen4-Coder (32B-A8B)** | 128K | 95.2% | — | — | — | — | 61.2% | LCB-comp 88.7% |
| **Zen4-Coder-Pro (72B-A18B)** | 128K | **96.8%** | — | — | — | — | **71.2%** | LCB-comp 91.4% |
| **Zen4-Max (480B-A48B)** | 128K | 94.7% | — | 93.4% | 79.8% | — | — | AIME24 81.4% |
| **Zen4-Ultra (1.02T-A96B)** | 256K | 96.1% | — | **95.2%** | 82.4% | — | 54.2% | IFEval 92.7% |

---

## 3. Deployment & Architectural Roadmap

Operating nine distinct dense, thinking, coder, and trillion-parameter sparse SKUs highlights a clear systems priority: unifying future capabilities onto fewer, ultra-sparse shared backbones to maximize kernel optimization and bring HHA long-context scaling and RLVR reasoning into single-node footprints.
