# Zen 1: Open-Weight Dense and Sparse MoDE Foundation Models Across Six Scaling Tiers

**Authors:** Antje Worring (CEO, Hanzo AI, Inc.), Zach Kelling (Founding CTO, Hanzo AI, Inc.), Hanzo AI Research & Zoo Labs Foundation  
**Affiliation:** Hanzo AI, Inc. · San Francisco, CA ([https://hanzo.ai](https://hanzo.ai)) & Zoo Labs Foundation ([https://zoo.ngo](https://zoo.ngo))  
**Date:** September 2025  
**Contact:** `research@hanzo.ai`

---

## Abstract

We present **Zen 1**, the inaugural generation of the Zen open-weight language model family developed jointly by **Hanzo AI, Inc.** and the **Zoo Labs Foundation**. Spanning six scaling tiers from compact dense checkpoints (`Zen-Nano 0.6B`, `Zen-Eco 4B`, `Zen-Base 7.2B`, `Zen-Code 14.4B`) to sparse Mixture-of-Domain-Experts (MoDE) architectures (`Zen-Next 80B-A3B` and `Zen-Max 480B-A48B`), Zen 1 standardizes pre-norm RMSNorm transformer blocks, SwiGLU feed-forward projections, Grouped-Query Attention (GQA), and extended-base RoPE ($\theta \in [10^6, 2 \times 10^6]$) up to 200K context. On standalone evaluations, `Zen-Base 7.2B` reaches **71.2%** HumanEval, **78.9%** GSM8K, and **72.3%** MMLU at 87 tok/s (BF16) and 156 tok/s (INT4 GPTQ, 4.6 GB); `Zen-Next 80B-A3B` reaches **84.6%** HumanEval, **92.1%** GSM8K, and **87.3%** MMLU at 3B active parameters; and `Zen-Max 480B-A48B` reaches **92.7%** MMLU, **96.2%** GSM8K, **78.2%** GPQA Diamond, and **66.7%** pass@1 on AIME 2024 (**91.3%** HumanEval on `Zen-Coder 480B`).

---

## 1. Foundational Design Objectives

1. **KV-Cache Compression via GQA:** Standardized Grouped-Query Attention (`32Q / 8KV` in `Zen-Base 7.2B`, a `4×` KV cache reduction).
2. **Decoupling Capacity from Active Compute:** Introduced sparse MoE / MoDE routing (`80B-A3B`, `480B-A48B`) combining always-active shared experts with top-8 routed experts.
3. **Unified Cross-Scale Decoder Grammar:** Shared pre-norm RMSNorm, SwiGLU, GQA, and extended-base RoPE from `300 MB` edge models to `480B` clusters.

---

## 2. Architecture & Scaling Specifications

| Tier / SKU | Total / Active | Structure | Context | Footprint (BF16 / Quant) | Measured Throughput |
| :--- | :---: | :--- | :---: | :--- | :--- |
| **Zen-Nano** | 0.6B / 0.6B | Dense GQA | 32K | 1.2 GB / 300 MB (4-bit) | 80–100 tok/s |
| **Zen-Eco** | 4.0B / 4.0B | Dense GQA | 32K | 8.0 GB / 2.0 GB | — |
| **Zen-Base** | 7.2B / 7.2B | 32L, D=4096, 32Q/8KV | 32K | 14.8 GB BF16 / 4.6 GB INT4 | 87 tok/s (BF16), 156 tok/s (INT4), 24–42 ms TTFT |
| **Zen-Code** | 14.4B / 14.4B | 40L Dense GQA | 64K | — | — |
| **Zen-Omni** | 30B / 3B | Sparse MM-MoE | 64K | — | — |
| **Zen-Next** | 80B / 3B | Sparse MoE | 128K | 1.5–6.0 GB active footprint | 60–80 tok/s |
| **Zen-Max / Coder** | 480B / 48B | 96L (80 MoE, 128E top-8 + 2 shared) | 200K | 17.5–70 GB (Coder tiers) | 28 tok/s (8×A100 TP8, b=1) |

---

## 3. Standalone Benchmark Results

| Zen 1 SKU | HumanEval | GSM8K | MMLU | GPQA Diamond | MATH | AIME 2024 | Additional Measured Results |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **Zen-Nano (0.6B)** | 22.6% | 62.0% | 51.7% | — | — | — | 300 MB INT4 edge |
| **Zen-Eco (4B)** | 35.2% | 74.8% | 62.3% | — | — | — | 2–8 GB tier |
| **Zen-Base (7.2B)** | 71.2% | 78.9% | 72.3% | — | — | — | 87 / 156 tok/s |
| **Zen-Code (14.4B)** | 87.2% | — | — | — | — | — | SWE-bench V: 28.4%; LCB 3mo: 54.2% |
| **Zen-32B-Code** | — | — | — | — | — | — | SWE-bench V: 34.8% |
| **Zen-Next (80B-A3B)** | 84.6% | 92.1% | 87.3% | — | — | — | 3B active, 128K |
| **Zen-Max (480B-A48B)** | 91.3%* | **96.2%** | **92.7%** | **78.2%** | **89.3%** | **66.7%** (p@1) | AIME24 p@32: 93.3%; *Coder 480B |

---

## 4. Limitations & Future Work

1. **Single-Modality Scope:** Production stacks need dedicated vision-language (`VL`), dense retrieval (`Embedding`), and moderation (`Guard`) models.
2. **Sub-Billion Distillation Deficit:** `Zen-Nano 0.6B` scores 22.6% HumanEval without teacher distillation, motivating teacher-to-edge logit distillation.
3. **Quadratic Full-Attention Scaling:** Uniform full GQA limits consumer-GPU long-context capacity, motivating sub-quadratic hybrid and recurrent attention mechanisms.
